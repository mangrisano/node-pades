import { constants as cryptoConstants, createHash, verify as cryptoVerify } from 'node:crypto';
import {
    TAG,
    decodeBitString,
    decodeDer,
    decodeIntegerBigInt,
    decodeOctetString,
    decodeOid,
    decodeTime,
    type DerNode,
} from '../asn1/der.js';
import { OID, oidToHashName, type HashAlgorithmName } from '../asn1/oids.js';
import { parseCertificate, type ParsedCertificate } from '../asn1/x509.js';

export type RevocationStatus = 'good' | 'revoked' | 'unknown';

export interface RevocationCheckResult {
    status: RevocationStatus;
    source: 'ocsp' | 'crl';
    signatureValid: boolean;
    thisUpdate?: Date;
    nextUpdate?: Date;
    revocationTime?: Date;
    error?: string;
}

function resolveSignatureDigestAlg(sigAlgOid: string, params?: DerNode): HashAlgorithmName | 'sha1' | undefined {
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
        case OID.RSASSA_PSS: {
            if (params?.tag === TAG.SEQUENCE) {
                for (const p of params.children) {
                    if (p.tagClass === 2 && p.tagNumber === 0 && p.children[0]?.children[0]) {
                        return oidToHashName(decodeOid(p.children[0]!.children[0]!));
                    }
                }
            }
            return 'sha256';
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
): boolean {
    if (!sigAlgNode.children[0]) return false;
    const sigAlgOid = decodeOid(sigAlgNode.children[0]!);
    const digestAlg = resolveSignatureDigestAlg(sigAlgOid, sigAlgNode.children[1]);
    if (!digestAlg) return false;

    const sigBytes = decodeBitString(sigBitStringNode);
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

/**
 * Parses and cryptographically verifies an RFC 5280 X.509 CRL (CertificateList)
 * against `issuerCert` and checks whether `subjectCert` is revoked.
 */
export function verifyCrlForCertificate(
    crlDer: Buffer,
    subjectCert: ParsedCertificate,
    issuerCert: ParsedCertificate,
): RevocationCheckResult | undefined {
    try {
        const root = decodeDer(crlDer);
        if (root.tag !== TAG.SEQUENCE || root.children.length < 3) return undefined;

        const tbsCertList = root.children[0]!;
        const sigAlgNode = root.children[1]!;
        const sigValNode = root.children[2]!;
        if (tbsCertList.tag !== TAG.SEQUENCE) return undefined;

        let idx = 0;
        // Optional version INTEGER
        if (tbsCertList.children[idx]?.tag === TAG.INTEGER) {
            idx++;
        }
        /* signature AlgorithmIdentifier */ idx++;
        const crlIssuerNode = tbsCertList.children[idx++];
        if (!crlIssuerNode || !crlIssuerNode.bytes.equals(issuerCert.subjectDer)) {
            return undefined; // CRL not issued by this CA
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

        // RFC 5280 §4.2.1.3: if issuer has KeyUsage, cRLSign must be set
        if (issuerCert.keyUsage && !issuerCert.keyUsage.cRLSign) {
            return {
                status: 'unknown',
                source: 'crl',
                signatureValid: false,
                thisUpdate,
                nextUpdate,
                error: 'CRL issuer certificate lacks cRLSign KeyUsage',
            };
        }

        const signatureValid = verifyAsn1Signature(
            tbsCertList.bytes,
            sigAlgNode,
            sigValNode,
            issuerCert,
        );
        if (!signatureValid) {
            return {
                status: 'unknown',
                source: 'crl',
                signatureValid: false,
                thisUpdate,
                nextUpdate,
                error: 'CRL cryptographic signature verification failed',
            };
        }

        // Check revokedCertificates SEQUENCE OF SEQUENCE { userCertificate INTEGER, revocationDate Time, ... }
        const targetSerial = decodeIntegerBigInt(decodeDer(subjectCert.serialNumberDer));
        if (tbsCertList.children[idx]?.tag === TAG.SEQUENCE) {
            const revokedList = tbsCertList.children[idx]!;
            for (const entry of revokedList.children) {
                if (entry.tag !== TAG.SEQUENCE || entry.children.length < 2) continue;
                const revokedSerial = decodeIntegerBigInt(entry.children[0]!);
                if (revokedSerial === targetSerial) {
                    const revocationTime = decodeTime(entry.children[1]!);
                    return {
                        status: 'revoked',
                        source: 'crl',
                        signatureValid: true,
                        thisUpdate,
                        nextUpdate,
                        revocationTime,
                    };
                }
            }
        }

        return {
            status: 'good',
            source: 'crl',
            signatureValid: true,
            thisUpdate,
            nextUpdate,
        };
    } catch {
        return undefined;
    }
}

/**
 * Parses and cryptographically verifies an RFC 6960 OCSPResponse (BasicOCSPResponse)
 * for `subjectCert` issued by `issuerCert`.
 */
export function verifyOcspForCertificate(
    ocspDer: Buffer,
    subjectCert: ParsedCertificate,
    issuerCert: ParsedCertificate,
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
        /* producedAt */ idx++;
        const responsesSeq = tbsResponseData.children[idx];
        if (!responsesSeq || responsesSeq.tag !== TAG.SEQUENCE) return undefined;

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

        // Verify OCSP responder signature (RFC 6960 §4.2.2.2):
        // Either signed directly by issuerCert, or by a delegated responder cert issued by issuerCert with id-kp-OCSPSigning EKU
        let signatureValid = verifyAsn1Signature(
            tbsResponseData.bytes,
            sigAlgNode,
            sigValNode,
            issuerCert,
        );
        if (!signatureValid) {
            for (const rc of responderCerts) {
                const isAuthorizedDelegated =
                    rc.extendedKeyUsage.includes(OID.EKU_OCSP_SIGNING) &&
                    rc.x509.checkIssued(issuerCert.x509) &&
                    rc.x509.verify(issuerCert.x509.publicKey);
                const isSameAsIssuer = rc.fingerprint256 === issuerCert.fingerprint256;
                if (
                    (isAuthorizedDelegated || isSameAsIssuer) &&
                    verifyAsn1Signature(tbsResponseData.bytes, sigAlgNode, sigValNode, rc)
                ) {
                    signatureValid = true;
                    break;
                }
            }
        }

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

        if (!signatureValid) {
            return {
                status: 'unknown',
                source: 'ocsp',
                signatureValid: false,
                thisUpdate,
                nextUpdate,
                error: 'OCSP response signature verification failed or unauthorized responder',
            };
        }

        // CertStatus ::= CHOICE { good [0] IMPLICIT NULL, revoked [1] IMPLICIT RevokedInfo, unknown [2] IMPLICIT UnknownInfo }
        if (certStatusNode.tagClass === 2 && certStatusNode.tagNumber === 0) {
            return { status: 'good', source: 'ocsp', signatureValid: true, thisUpdate, nextUpdate };
        }
        if (certStatusNode.tagClass === 2 && certStatusNode.tagNumber === 1) {
            let revocationTime: Date | undefined;
            if (certStatusNode.children[0]) {
                try {
                    revocationTime = decodeTime(certStatusNode.children[0]!);
                } catch {
                    // ignore
                }
            }
            return {
                status: 'revoked',
                source: 'ocsp',
                signatureValid: true,
                thisUpdate,
                nextUpdate,
                revocationTime,
            };
        }
        return { status: 'unknown', source: 'ocsp', signatureValid: true, thisUpdate, nextUpdate };
    } catch {
        return undefined;
    }
}
