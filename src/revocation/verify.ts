import { constants as cryptoConstants, createHash, verify as cryptoVerify } from 'node:crypto';
import {
    TAG,
    decodeBitString,
    decodeDer,
    decodeIntegerBigInt,
    decodeOctetString,
    decodeOid,
    decodeTime,
    subMillisDigits,
    type DerNode,
} from '../asn1/der.js';
import { OID, oidToHashName, type CmsHashAlgorithmName } from '../asn1/oids.js';
import { parseCertificate, type ParsedCertificate } from '../asn1/x509.js';
import { isPublicKeyStrongEnough } from '../cms/parser.js';

export type RevocationStatus = 'good' | 'revoked' | 'unknown';

export type CrlReasonName =
    | 'unspecified'
    | 'keyCompromise'
    | 'cACompromise'
    | 'affiliationChanged'
    | 'superseded'
    | 'cessationOfOperation'
    | 'certificateHold'
    | 'removeFromCRL'
    | 'privilegeWithdrawn'
    | 'aACompromise';

const CRL_REASON_MAP: Record<number, CrlReasonName> = {
    0: 'unspecified',
    1: 'keyCompromise',
    2: 'cACompromise',
    3: 'affiliationChanged',
    4: 'superseded',
    5: 'cessationOfOperation',
    6: 'certificateHold',
    8: 'removeFromCRL',
    9: 'privilegeWithdrawn',
    10: 'aACompromise',
};

export interface RevocationCheckResult {
    status: RevocationStatus;
    source: 'ocsp' | 'crl';
    signatureValid: boolean;
    thisUpdate?: Date;
    nextUpdate?: Date;
    producedAt?: Date;
    revocationTime?: Date;
    revocationSubMillis?: string;
    /** RFC 5280 §5.3.1 CRLReason (e.g. keyCompromise, cACompromise, superseded) */
    revocationReason?: CrlReasonName;
    /** Delegated OCSP responder certificate that signed the BasicOCSPResponse, if distinct from issuer */
    responderCert?: ParsedCertificate;
    error?: string;
}

function resolveSignatureDigestAlg(sigAlgOid: string, params?: DerNode): CmsHashAlgorithmName | undefined {
    switch (sigAlgOid) {
        case OID.SHA1_WITH_RSA:
            return 'sha1';
        case OID.SHA256_WITH_RSA:
        case OID.ECDSA_WITH_SHA256:
            return 'sha256';
        case OID.SHA384_WITH_RSA:
        case OID.ECDSA_WITH_SHA384:
            return 'sha384';
        case OID.SHA512_WITH_RSA:
        case OID.ECDSA_WITH_SHA512:
            return 'sha512';
        case OID.RSASSA_PKCS1V15_WITH_SHA3_256:
        case OID.ECDSA_WITH_SHA3_256:
            return 'sha3-256';
        case OID.RSASSA_PKCS1V15_WITH_SHA3_384:
        case OID.ECDSA_WITH_SHA3_384:
            return 'sha3-384';
        case OID.RSASSA_PKCS1V15_WITH_SHA3_512:
        case OID.ECDSA_WITH_SHA3_512:
            return 'sha3-512';
        case OID.RSASSA_PSS: {
            if (params?.tag === TAG.SEQUENCE) {
                for (const p of params.children) {
                    if (p.tagClass === 2 && p.tagNumber === 0 && p.children[0]?.children[0]) {
                        return oidToHashName(decodeOid(p.children[0]!.children[0]!));
                    }
                }
            }
            // RFC 4055 §3.1: default hashAlgorithm when omitted is SHA-1
            return 'sha1';
        }
        default:
            return undefined;
    }
}

function verifyAsn1Signature(
    tbsBytes: Buffer,
    sigAlgNode: DerNode,
    sigBitStringNode: DerNode,
    signerCert: ParsedCertificate,
    allowWeakAlgorithms = false,
): boolean {
    if (!sigAlgNode.children[0]) return false;
    const sigAlgOid = decodeOid(sigAlgNode.children[0]!);
    const sigBytes = decodeBitString(sigBitStringNode);

    if (sigAlgOid === OID.ED25519 || sigAlgOid === OID.ED448) {
        const expectedKeyType = sigAlgOid === OID.ED25519 ? 'ed25519' : 'ed448';
        if (signerCert.x509.publicKey.asymmetricKeyType !== expectedKeyType) return false;
        return cryptoVerify(null, tbsBytes, signerCert.x509.publicKey, sigBytes);
    }

    const digestAlg = resolveSignatureDigestAlg(sigAlgOid, sigAlgNode.children[1]);
    if (!digestAlg) return false;
    if (!allowWeakAlgorithms && (digestAlg === 'sha1' || !isPublicKeyStrongEnough(signerCert))) {
        return false;
    }

    if (sigAlgOid === OID.RSASSA_PSS) {
        return cryptoVerify(
            digestAlg,
            tbsBytes,
            {
                key: signerCert.x509.publicKey,
                padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
                saltLength: cryptoConstants.RSA_PSS_SALTLEN_AUTO,
            },
            sigBytes,
        );
    }
    return cryptoVerify(digestAlg, tbsBytes, signerCert.x509.publicKey, sigBytes);
}

interface ParsedCrlExtensions {
    crlNumber?: bigint;
    deltaCrlIndicator?: bigint;
    /** URIs extracted from IssuingDistributionPoint [0] distributionPoint.fullName, if present */
    idpDistributionPointUris?: string[];
    unsupportedIdpScope: boolean;
}

/**
 * Parses TBSCertList [0] EXPLICIT crlExtensions for cRLNumber (2.5.29.20),
 * deltaCRLIndicator (2.5.29.27), and IssuingDistributionPoint (2.5.29.28) (RFC 5280 §5.2).
 */
function parseCrlScopeExtensions(tbsCertList: DerNode, startIdx: number): ParsedCrlExtensions {
    const result: ParsedCrlExtensions = { unsupportedIdpScope: false };
    for (let i = startIdx; i < tbsCertList.children.length; i++) {
        const child = tbsCertList.children[i]!;
        if (child.tagClass === 2 && child.tagNumber === 0 && child.children[0]) {
            const extSeq = child.children[0]!;
            for (const ext of extSeq.children) {
                if (ext.children.length < 2) continue;
                const extOid = decodeOid(ext.children[0]!);
                const valNode =
                    ext.children.length >= 3 && ext.children[1]!.tag === TAG.BOOLEAN
                        ? ext.children[2]!
                        : ext.children[1]!;
                if (extOid === OID.CRL_NUMBER) {
                    try {
                        const n = decodeDer(valNode.content);
                        if (n.tag === TAG.INTEGER) result.crlNumber = decodeIntegerBigInt(n);
                        else result.unsupportedIdpScope = true;
                    } catch {
                        result.unsupportedIdpScope = true;
                    }
                } else if (extOid === OID.DELTA_CRL_INDICATOR) {
                    try {
                        const n = decodeDer(valNode.content);
                        if (n.tag === TAG.INTEGER) result.deltaCrlIndicator = decodeIntegerBigInt(n);
                        else result.unsupportedIdpScope = true;
                    } catch {
                        result.unsupportedIdpScope = true;
                    }
                } else if (extOid === OID.ISSUING_DISTRIBUTION_POINT) {
                    try {
                        const idp = decodeDer(valNode.content);
                        for (const field of idp.children) {
                            if (field.tagClass !== 2) continue;
                            if (field.tagNumber === 0) {
                                // [0] distributionPoint DistributionPointName ::= CHOICE { fullName [0] GeneralNames, nameRelativeToCRLIssuer [1] RDN }
                                const dpn = field.children[0];
                                if (dpn && dpn.tagClass === 2 && dpn.tagNumber === 0) {
                                    const uris: string[] = [];
                                    for (const gn of dpn.children) {
                                        if (gn.tagClass === 2 && gn.tagNumber === 6 && !gn.constructed) {
                                            uris.push(gn.content.toString('ascii'));
                                        }
                                    }
                                    if (uris.length === 0) {
                                        result.unsupportedIdpScope = true;
                                    } else {
                                        result.idpDistributionPointUris = uris;
                                    }
                                } else {
                                    result.unsupportedIdpScope = true;
                                }
                            } else if (field.tagNumber >= 1 && field.tagNumber <= 5) {
                                // [1] onlyContainsUserCerts, [2] onlyContainsCACerts, [3] onlySomeReasons, [4] indirectCRL, [5] onlyContainsAttributeCerts
                                result.unsupportedIdpScope = true;
                            }
                        }
                    } catch {
                        result.unsupportedIdpScope = true;
                    }
                }
            }
        }
    }
    return result;
}

interface InternalCrlEvaluation {
    result: RevocationCheckResult;
    crlNumber?: bigint;
    deltaCrlIndicator?: bigint;
    idpUris?: string[];
}

function evaluateSingleCrl(
    crlDer: Buffer,
    subjectCert: ParsedCertificate,
    issuerCert: ParsedCertificate,
    options?: { allowWeakAlgorithms?: boolean },
): InternalCrlEvaluation | undefined {
    try {
        const root = decodeDer(crlDer);
        if (root.tag !== TAG.SEQUENCE || root.children.length < 3) return undefined;

        const tbsCertList = root.children[0]!;
        const sigAlgNode = root.children[1]!;
        const sigValNode = root.children[2]!;
        if (tbsCertList.tag !== TAG.SEQUENCE) return undefined;

        let idx = 0;
        if (tbsCertList.children[idx]?.tag === TAG.INTEGER) {
            idx++;
        }
        /* signature AlgorithmIdentifier */ idx++;
        const crlIssuerNode = tbsCertList.children[idx++];
        if (!crlIssuerNode || !crlIssuerNode.bytes.equals(issuerCert.subjectDer)) {
            return undefined;
        }

        const thisUpdateNode = tbsCertList.children[idx++];
        const thisUpdate = thisUpdateNode ? decodeTime(thisUpdateNode) : undefined;

        let nextUpdate: Date | undefined;
        if (
            tbsCertList.children[idx]?.tag === TAG.UTC_TIME ||
            tbsCertList.children[idx]?.tag === TAG.GENERALIZED_TIME
        ) {
            nextUpdate = decodeTime(tbsCertList.children[idx++]!);
        }

        if (issuerCert.keyUsageMalformed || (issuerCert.keyUsage && !issuerCert.keyUsage.cRLSign)) {
            return {
                result: {
                    status: 'unknown',
                    source: 'crl',
                    signatureValid: false,
                    thisUpdate,
                    nextUpdate,
                    error: 'CRL issuer certificate lacks cRLSign KeyUsage',
                },
            };
        }

        const signatureValid = verifyAsn1Signature(
            tbsCertList.bytes,
            sigAlgNode,
            sigValNode,
            issuerCert,
            Boolean(options?.allowWeakAlgorithms),
        );
        if (!signatureValid) {
            return {
                result: {
                    status: 'unknown',
                    source: 'crl',
                    signatureValid: false,
                    thisUpdate,
                    nextUpdate,
                    error: 'CRL cryptographic signature verification failed',
                },
            };
        }

        const scope = parseCrlScopeExtensions(tbsCertList, idx);
        if (scope.unsupportedIdpScope) {
            return {
                result: {
                    status: 'unknown',
                    source: 'crl',
                    signatureValid: true,
                    thisUpdate,
                    nextUpdate,
                    error: 'CRL is a partitioned or indirect CRL (incomplete scope)',
                },
            };
        }
        // RFC 5280 §6.3.3(b)(2)(i): if IDP specifies [0] distributionPoint, at least one URI must match subjectCert's CDP
        if (scope.idpDistributionPointUris) {
            const certCdpSet = new Set(subjectCert.crlUrls.map((u) => u.trim()));
            const matchesCdp = scope.idpDistributionPointUris.some((u) => certCdpSet.has(u.trim()));
            if (!matchesCdp) {
                return {
                    result: {
                        status: 'unknown',
                        source: 'crl',
                        signatureValid: true,
                        thisUpdate,
                        nextUpdate,
                        error: 'CRL IssuingDistributionPoint does not match certificate CRLDistributionPoints',
                    },
                };
            }
        }

        const targetSerial = decodeIntegerBigInt(decodeDer(subjectCert.serialNumberDer));
        if (tbsCertList.children[idx]?.tag === TAG.SEQUENCE) {
            const revokedList = tbsCertList.children[idx]!;
            for (const entry of revokedList.children) {
                if (entry.tag !== TAG.SEQUENCE || entry.children.length < 2) continue;
                const revokedSerial = decodeIntegerBigInt(entry.children[0]!);
                if (revokedSerial === targetSerial) {
                    const revocationTime = decodeTime(entry.children[1]!);
                    let revocationReason: CrlReasonName | undefined;
                    if (entry.children[2]?.tag === TAG.SEQUENCE) {
                        for (const ext of entry.children[2]!.children) {
                            if (ext.children.length < 2) continue;
                            if (decodeOid(ext.children[0]!) === OID.CRL_REASON) {
                                const valNode =
                                    ext.children.length >= 3 && ext.children[1]!.tag === TAG.BOOLEAN
                                        ? ext.children[2]!
                                        : ext.children[1]!;
                                try {
                                    const enumNode = decodeDer(valNode.content);
                                    if (enumNode.tag === TAG.ENUMERATED) {
                                        revocationReason = CRL_REASON_MAP[Number(decodeIntegerBigInt(enumNode))];
                                    }
                                } catch {
                                    // ignore malformed reason
                                }
                            }
                        }
                    }
                    return {
                        crlNumber: scope.crlNumber,
                        deltaCrlIndicator: scope.deltaCrlIndicator,
                        idpUris: scope.idpDistributionPointUris,
                        result: {
                            status: 'revoked',
                            source: 'crl',
                            signatureValid: true,
                            thisUpdate,
                            nextUpdate,
                            revocationTime,
                            revocationSubMillis: subMillisDigits(entry.children[1]!),
                            revocationReason,
                        },
                    };
                }
            }
        }

        return {
            crlNumber: scope.crlNumber,
            deltaCrlIndicator: scope.deltaCrlIndicator,
            idpUris: scope.idpDistributionPointUris,
            result: {
                status: 'good',
                source: 'crl',
                signatureValid: true,
                thisUpdate,
                nextUpdate,
            },
        };
    } catch {
        return undefined;
    }
}

/**
 * Parses and cryptographically verifies a single RFC 5280 X.509 CRL (CertificateList)
 * against `issuerCert` and checks whether `subjectCert` is revoked.
 * Standalone delta-CRLs return status='unknown' (use `verifyCrlSetForCertificate` to combine Base + Delta CRLs).
 */
export function verifyCrlForCertificate(
    crlDer: Buffer,
    subjectCert: ParsedCertificate,
    issuerCert: ParsedCertificate,
    options?: { allowWeakAlgorithms?: boolean },
): RevocationCheckResult | undefined {
    const evalRes = evaluateSingleCrl(crlDer, subjectCert, issuerCert, options);
    if (!evalRes) return undefined;
    if (evalRes.deltaCrlIndicator !== undefined) {
        return {
            status: 'unknown',
            source: 'crl',
            signatureValid: evalRes.result.signatureValid,
            thisUpdate: evalRes.result.thisUpdate,
            nextUpdate: evalRes.result.nextUpdate,
            error: 'Standalone delta-CRL is incomplete without a matching base CRL (RFC 5280 §5.2.4)',
        };
    }
    return evalRes.result;
}

/**
 * Verifies a set of CRLs from `/DSS`, combining verified Base CRLs with matching RFC 5280 §5.2.4
 * Delta CRLs (`deltaCRLIndicator <= base.cRLNumber`, including `removeFromCRL` un-revocation).
 */
export function verifyCrlSetForCertificate(
    crlsDer: Buffer[],
    subjectCert: ParsedCertificate,
    issuerCert: ParsedCertificate,
    options?: { allowWeakAlgorithms?: boolean },
): RevocationCheckResult[] {
    const bases: InternalCrlEvaluation[] = [];
    const deltas: InternalCrlEvaluation[] = [];

    for (const crlDer of crlsDer) {
        const evalRes = evaluateSingleCrl(crlDer, subjectCert, issuerCert, options);
        if (!evalRes || !evalRes.result.signatureValid || evalRes.result.status === 'unknown') continue;
        if (evalRes.deltaCrlIndicator !== undefined) {
            deltas.push(evalRes);
        } else {
            bases.push(evalRes);
        }
    }

    const out: RevocationCheckResult[] = [];
    for (const base of bases) {
        out.push(base.result);
        if (base.crlNumber === undefined) continue;
        for (const delta of deltas) {
            // RFC 5280 §5.2.4: delta MUST have cRLNumber > base.cRLNumber, cRLNumber > deltaCRLIndicator,
            // deltaCRLIndicator <= base.cRLNumber, matching IDP scope, and delta.thisUpdate >= base.thisUpdate
            if (delta.crlNumber === undefined) continue;
            if (delta.deltaCrlIndicator! > base.crlNumber) continue;
            if (delta.crlNumber <= base.crlNumber || delta.crlNumber <= delta.deltaCrlIndicator!) continue;
            const baseIdpKey = (base.idpUris ?? []).slice().sort().join('\0');
            const deltaIdpKey = (delta.idpUris ?? []).slice().sort().join('\0');
            if (baseIdpKey !== deltaIdpKey) continue;
            if (
                delta.result.thisUpdate &&
                base.result.thisUpdate &&
                delta.result.thisUpdate.getTime() < base.result.thisUpdate.getTime()
            ) {
                continue;
            }

            const mergedThisUpdate = delta.result.thisUpdate ?? base.result.thisUpdate;
            const mergedNextUpdate = delta.result.nextUpdate ?? base.result.nextUpdate;

            if (delta.result.status === 'revoked') {
                if (delta.result.revocationReason === 'removeFromCRL') {
                    // RFC 5280 §5.2.4: removeFromCRL un-revokes a certificate previously on certificateHold
                    const wasHoldOrGood =
                        base.result.status === 'good' || base.result.revocationReason === 'certificateHold';
                    out.push(
                        wasHoldOrGood
                            ? {
                                  status: 'good',
                                  source: 'crl',
                                  signatureValid: true,
                                  thisUpdate: mergedThisUpdate,
                                  nextUpdate: mergedNextUpdate,
                              }
                            : {
                                  ...base.result,
                                  thisUpdate: mergedThisUpdate,
                                  nextUpdate: mergedNextUpdate,
                              },
                    );
                } else {
                    out.push({
                        ...delta.result,
                        thisUpdate: mergedThisUpdate,
                        nextUpdate: mergedNextUpdate,
                    });
                }
            } else {
                out.push({
                    ...base.result,
                    thisUpdate: mergedThisUpdate,
                    nextUpdate: mergedNextUpdate,
                });
            }
        }
    }
    return out;
}

/**
 * Parses and cryptographically verifies an RFC 6960 OCSPResponse (BasicOCSPResponse)
 * for `subjectCert` issued by `issuerCert`.
 */
export function verifyOcspForCertificate(
    ocspDer: Buffer,
    subjectCert: ParsedCertificate,
    issuerCert: ParsedCertificate,
    options?: { allowWeakAlgorithms?: boolean; expectedNonce?: Buffer; requireNonce?: boolean },
): RevocationCheckResult | undefined {
    try {
        const root = decodeDer(ocspDer);
        if (root.tag !== TAG.SEQUENCE || root.children.length < 2) return undefined;

        const responseStatus = Number(decodeIntegerBigInt(root.children[0]!));
        if (responseStatus !== 0) return undefined;

        const respBytesCtx = root.children[1]!;
        const respBytesSeq = respBytesCtx.children[0];
        if (!respBytesSeq || respBytesSeq.children.length < 2) return undefined;

        const respTypeOid = decodeOid(respBytesSeq.children[0]!);
        if (respTypeOid !== OID.OCSP_BASIC) return undefined;

        const basicDer = decodeOctetString(respBytesSeq.children[1]!);
        const basic = decodeDer(basicDer);
        if (basic.tag !== TAG.SEQUENCE || basic.children.length < 3) return undefined;

        const tbsResponseData = basic.children[0]!;
        const sigAlgNode = basic.children[1]!;
        const sigValNode = basic.children[2]!;

        // Optional [0] EXPLICIT certs SEQUENCE OF Certificate
        const responderCerts: ParsedCertificate[] = [];
        if (basic.children[3]?.tagClass === 2 && basic.children[3]?.tagNumber === 0) {
            const certsSeq = basic.children[3]!.children[0];
            if (certsSeq) {
                for (const c of certsSeq.children) {
                    try {
                        responderCerts.push(parseCertificate(c.bytes));
                    } catch {
                        // ignore malformed cert
                    }
                }
            }
        }

        // Parse ResponseData: optional [0] version, responderID, producedAt, responses SEQUENCE OF SingleResponse
        let idx = 0;
        if (tbsResponseData.children[idx]?.tagClass === 2 && tbsResponseData.children[idx]?.tagNumber === 0) {
            idx++;
        }
        /* responderID */ idx++;
        const producedAtNode = tbsResponseData.children[idx++];
        const producedAt = producedAtNode ? decodeTime(producedAtNode) : undefined;
        const responsesSeq = tbsResponseData.children[idx++];
        if (!responsesSeq || responsesSeq.tag !== TAG.SEQUENCE) return undefined;

        // Optional [1] EXPLICIT responseExtensions SEQUENCE OF Extension (RFC 6960 §4.2.1 / RFC 8954)
        let responseNonce: Buffer | undefined;
        const respExtCtx = tbsResponseData.children[idx];
        if (respExtCtx?.tagClass === 2 && respExtCtx.tagNumber === 1 && respExtCtx.children[0]?.tag === TAG.SEQUENCE) {
            for (const ext of respExtCtx.children[0]!.children) {
                if (ext.children.length < 2) continue;
                if (decodeOid(ext.children[0]!) === OID.OCSP_NONCE) {
                    const valNode =
                        ext.children.length >= 3 && ext.children[1]!.tag === TAG.BOOLEAN
                            ? ext.children[2]!
                            : ext.children[1]!;
                    const rawVal = valNode.content;
                    try {
                        const inner = decodeDer(rawVal);
                        responseNonce =
                            inner.tag === TAG.OCTET_STRING && inner.end === rawVal.length
                                ? decodeOctetString(inner)
                                : rawVal;
                    } catch {
                        responseNonce = rawVal;
                    }
                    break;
                }
            }
        }

        const targetSerial = decodeIntegerBigInt(decodeDer(subjectCert.serialNumberDer));

        // Find matching SingleResponse by CertID
        let matchedSingle: DerNode | undefined;
        for (const single of responsesSeq.children) {
            if (single.tag !== TAG.SEQUENCE || single.children.length < 3) continue;
            const certId = single.children[0]!;
            if (certId.tag !== TAG.SEQUENCE || certId.children.length < 4) continue;

            const hashAlgOid = decodeOid(certId.children[0]!.children[0]!);
            const hashAlg = oidToHashName(hashAlgOid);
            if (!hashAlg) continue;

            const issuerNameHash = decodeOctetString(certId.children[1]!);
            const issuerKeyHash = decodeOctetString(certId.children[2]!);
            const serial = decodeIntegerBigInt(certId.children[3]!);

            if (serial !== targetSerial) continue;
            const expectedNameHash = createHash(hashAlg).update(issuerCert.subjectDer).digest();
            const expectedKeyHash = createHash(hashAlg).update(issuerCert.subjectPublicKeyBytes).digest();
            if (issuerNameHash.equals(expectedNameHash) && issuerKeyHash.equals(expectedKeyHash)) {
                matchedSingle = single;
                break;
            }
        }

        if (!matchedSingle) return undefined;

        const certStatusNode = matchedSingle.children[1]!;
        const thisUpdate = decodeTime(matchedSingle.children[2]!);
        let nextUpdate: Date | undefined;
        if (
            matchedSingle.children[3]?.tagClass === 2 &&
            matchedSingle.children[3]?.tagNumber === 0 &&
            matchedSingle.children[3]?.children[0]
        ) {
            nextUpdate = decodeTime(matchedSingle.children[3]!.children[0]!);
        }

        // Verify OCSP responder signature (RFC 6960 §4.2.2.2):
        // Either signed directly by issuerCert, or by a delegated responder cert issued by issuerCert
        // with id-kp-OCSPSigning EKU and valid at producedAt (or thisUpdate)
        let signatureValid = verifyAsn1Signature(
            tbsResponseData.bytes,
            sigAlgNode,
            sigValNode,
            issuerCert,
            Boolean(options?.allowWeakAlgorithms),
        );
        let delegatedResponderCert: ParsedCertificate | undefined;
        const responderCheckTime = producedAt ?? thisUpdate;
        if (!signatureValid) {
            for (const rc of responderCerts) {
                const responderTimeValid =
                    responderCheckTime.getTime() >= rc.validFrom.getTime() &&
                    responderCheckTime.getTime() <= rc.validTo.getTime();
                const isAuthorizedDelegated =
                    responderTimeValid &&
                    !rc.hasUnknownCriticalExtension &&
                    !rc.keyUsageMalformed &&
                    rc.extendedKeyUsage.includes(OID.EKU_OCSP_SIGNING) &&
                    rc.x509.checkIssued(issuerCert.x509) &&
                    rc.x509.verify(issuerCert.x509.publicKey);
                const isSameAsIssuer = rc.fingerprint256 === issuerCert.fingerprint256;
                if (
                    (isAuthorizedDelegated || isSameAsIssuer) &&
                    verifyAsn1Signature(
                        tbsResponseData.bytes,
                        sigAlgNode,
                        sigValNode,
                        rc,
                        Boolean(options?.allowWeakAlgorithms),
                    )
                ) {
                    signatureValid = true;
                    if (!isSameAsIssuer) {
                        delegatedResponderCert = rc;
                    }
                    break;
                }
            }
        }

        if (!signatureValid) {
            return {
                status: 'unknown',
                source: 'ocsp',
                signatureValid: false,
                thisUpdate,
                nextUpdate,
                producedAt,
                error: 'OCSP response signature verification failed or unauthorized responder',
            };
        }

        if (options?.requireNonce && !options?.expectedNonce) {
            return {
                status: 'unknown',
                source: 'ocsp',
                signatureValid: false,
                thisUpdate,
                nextUpdate,
                producedAt,
                error: 'OCSP nonce verification required but no expectedNonce was provided',
            };
        }

        if (options?.expectedNonce) {
            if (responseNonce) {
                if (!responseNonce.equals(options.expectedNonce)) {
                    return {
                        status: 'unknown',
                        source: 'ocsp',
                        signatureValid: false,
                        thisUpdate,
                        nextUpdate,
                        producedAt,
                        error: 'OCSP response nonce does not match request nonce',
                    };
                }
            } else if (options.requireNonce) {
                return {
                    status: 'unknown',
                    source: 'ocsp',
                    signatureValid: false,
                    thisUpdate,
                    nextUpdate,
                    producedAt,
                    error: 'OCSP response omitted required nonce extension',
                };
            }
        }

        // CertStatus ::= CHOICE { good [0] IMPLICIT NULL, revoked [1] IMPLICIT RevokedInfo, unknown [2] IMPLICIT UnknownInfo }
        if (certStatusNode.tagClass === 2 && certStatusNode.tagNumber === 0) {
            return {
                status: 'good',
                source: 'ocsp',
                signatureValid: true,
                thisUpdate,
                nextUpdate,
                producedAt,
                responderCert: delegatedResponderCert,
            };
        }
        if (certStatusNode.tagClass === 2 && certStatusNode.tagNumber === 1) {
            let revocationTime: Date | undefined;
            let revocationReason: CrlReasonName | undefined;
            if (certStatusNode.children[0]) {
                try {
                    revocationTime = decodeTime(certStatusNode.children[0]!);
                } catch {
                    // ignore
                }
            }
            // Optional [0] EXPLICIT CRLReason ENUMERATED inside RevokedInfo (RFC 6960 §4.2.1)
            if (
                certStatusNode.children[1]?.tagClass === 2 &&
                certStatusNode.children[1]?.tagNumber === 0 &&
                certStatusNode.children[1]?.children[0]?.tag === TAG.ENUMERATED
            ) {
                revocationReason =
                    CRL_REASON_MAP[Number(decodeIntegerBigInt(certStatusNode.children[1]!.children[0]!))];
            }
            return {
                status: 'revoked',
                source: 'ocsp',
                signatureValid: true,
                thisUpdate,
                nextUpdate,
                producedAt,
                revocationTime,
                revocationSubMillis: revocationTime ? subMillisDigits(certStatusNode.children[0]!) : undefined,
                revocationReason,
                responderCert: delegatedResponderCert,
            };
        }
        return {
            status: 'unknown',
            source: 'ocsp',
            signatureValid: true,
            thisUpdate,
            nextUpdate,
            producedAt,
            responderCert: delegatedResponderCert,
        };
    } catch {
        return undefined;
    }
}
