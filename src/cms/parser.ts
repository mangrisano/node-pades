import { constants as cryptoConstants, createHash, verify as cryptoVerify } from 'node:crypto';
import {
    TAG,
    decodeDer,
    decodeIntegerBigInt,
    decodeOctetString,
    decodeOid,
    decodeTime,
    encodeTlv,
    subMillisDigits,
    type DerNode,
} from '../asn1/der.js';
import { OID, hashNameToOid, oidToHashName, type CmsHashAlgorithmName } from '../asn1/oids.js';
import { parseCertificate, type ParsedCertificate } from '../asn1/x509.js';

export interface ParsedTstInfo {
    version: number;
    policyOid: string;
    hashAlgorithmOid: string;
    hashAlgorithm?: CmsHashAlgorithmName;
    hashedMessage: Buffer;
    serialNumber: bigint;
    genTime: Date;
    accuracyMicros?: bigint;
    ordering?: boolean;
    /** Fractional second digits beyond Date's millisecond precision. */
    subMillis?: string;
    nonce?: bigint;
}

export interface ParsedEssCertId {
    hashAlgorithmOid?: string;
    hashAlg?: CmsHashAlgorithmName;
    certHash: Buffer;
    /** Optional IssuerSerial from ESSCertIDv2 / ESSCertID (RFC 5035 §4 / RFC 2634 §5.4.1) */
    issuerSerial?: {
        issuerDer?: Buffer;
        serialNumberDer?: Buffer;
    };
}

export interface ParsedCmsSignedData {
    contentTypeOid: string;
    encapContentTypeOid: string;
    encapContent?: Buffer;
    certificates: ParsedCertificate[];
    /** True if SignedData contains a [1] crls field (forbidden by ETSI EN 319 142-1 for PAdES-B) */
    hasCrls: boolean;
    signerInfo: {
        version: number;
        issuerDer?: Buffer;
        serialNumberDer?: Buffer;
        subjectKeyIdentifier?: Buffer;
        digestAlgorithmOid: string;
        digestAlgorithm?: CmsHashAlgorithmName;
        signatureAlgorithmOid: string;
        signatureAlgorithmParams?: DerNode;
        signatureValue: Buffer;
        signedAttrsRawSet?: Buffer;
        messageDigest?: Buffer;
        contentTypeAttrOid?: string;
        signingTime?: Date;
        /** Any attribute OIDs forbidden by ETSI EN 319 142-1 Table 1 (e.g. content-hints/reference/identifier, signer-location) */
        forbiddenPadesAttrOids: string[];
        /** Signature policy OID (id-aa-ets-sigPolicyId), if present (PAdES-EPES) */
        signaturePolicyOid?: string;
        /** Signature policy hash (OtherHashAlgAndValue) from id-aa-ets-sigPolicyId, if present */
        signaturePolicyHash?: { hashAlg?: CmsHashAlgorithmName; hashValue: Buffer };
        /** Commitment type OID (id-aa-ets-commitmentType), if present */
        commitmentTypeOid?: string;
        /** Claimed signer roles from signer-attributes-v2, if present */
        claimedRoles?: string[];
        /** True if signer-attributes-v2 contains certifiedAttributesV2 [1] */
        hasCertifiedAttributes?: boolean;
        /** True if signer-attributes-v2 contains signedAssertions [2] */
        hasSignedAssertions?: boolean;
        /** Content timestamp token DER (id-aa-ets-contentTimestamp), if present */
        contentTimestampTokenDer?: Buffer;
        /** True if unsignedAttrs contains id-aa-ets-sigPolicyStore */
        hasSignaturePolicyStore?: boolean;
        /** Parsed SignaturePolicyStore (ETSI EN 319 122-1 §5.2.9), if present */
        signaturePolicyStore?: {
            oid?: string;
            uri?: string;
            document?: Buffer;
            localUri?: string;
            malformed?: boolean;
        };
        essCertIdV2Hashes: ParsedEssCertId[];
        essCertIdV1Hashes: ParsedEssCertId[];
        signatureTimestampTokenDer?: Buffer;
    };
    signerCertificate?: ParsedCertificate;
}

function parseIssuerSerial(node: DerNode | undefined): ParsedEssCertId['issuerSerial'] | undefined {
    if (!node) return undefined;
    if (node.tag !== TAG.SEQUENCE || node.children.length < 2) {
        // Fail-closed: malformed IssuerSerial node must be rejected by verifyEssCertId
        return { issuerDer: undefined, serialNumberDer: undefined };
    }
    const generalNames = node.children[0]!;
    const serialNode = node.children[1]!;
    let issuerDer: Buffer | undefined;
    if (generalNames.tag === TAG.SEQUENCE) {
        for (const gn of generalNames.children) {
            // GeneralName [4] EXPLICIT directoryName (Name)
            if (gn.tagClass === 2 && gn.tagNumber === 4 && gn.children[0]) {
                issuerDer = gn.children[0]!.bytes;
                break;
            }
        }
    }
    const serialNumberDer = serialNode.tag === TAG.INTEGER ? serialNode.bytes : undefined;
    return { issuerDer, serialNumberDer };
}

export function parseCmsSignedData(cmsDer: Buffer): ParsedCmsSignedData {
    const contentInfo = decodeDer(cmsDer);
    if (contentInfo.tag !== TAG.SEQUENCE || contentInfo.children.length < 2) {
        throw new Error('Invalid CMS ContentInfo');
    }
    const contentTypeOid = decodeOid(contentInfo.children[0]!);
    if (contentTypeOid !== OID.SIGNED_DATA) {
        throw new Error(`Expected CMS SignedData (${OID.SIGNED_DATA}), got ${contentTypeOid}`);
    }
    const signedDataWrapper = contentInfo.children[1]!;
    const signedData = signedDataWrapper.children[0];
    if (!signedData || signedData.tag !== TAG.SEQUENCE) {
        throw new Error('Invalid CMS SignedData');
    }

    let idx = 0;
    /* version */ idx++;
    /* digestAlgorithms */ idx++;
    const encapContentInfo = signedData.children[idx++]!;
    const encapContentTypeOid = decodeOid(encapContentInfo.children[0]!);
    let encapContent: Buffer | undefined;
    if (encapContentInfo.children.length > 1) {
        const eContentCtx = encapContentInfo.children[1]!;
        if (eContentCtx.children[0]) {
            encapContent = decodeOctetString(eContentCtx.children[0]!);
        }
    }

    const certificates: ParsedCertificate[] = [];
    // Optional [0] certificates
    if (signedData.children[idx]?.tagClass === 2 && signedData.children[idx]?.tagNumber === 0) {
        const certsNode = signedData.children[idx++]!;
        for (const cNode of certsNode.children) {
            if (cNode.tag === TAG.SEQUENCE) {
                try {
                    certificates.push(parseCertificate(cNode.bytes));
                } catch {
                    // Skip non-X.509 certificate choices (e.g. attribute certs)
                }
            }
        }
    }
    // Optional [1] crls
    let hasCrls = false;
    if (signedData.children[idx]?.tagClass === 2 && signedData.children[idx]?.tagNumber === 1) {
        hasCrls = signedData.children[idx]!.children.length > 0;
        idx++;
    }

    const signerInfosSet = signedData.children[idx];
    if (!signerInfosSet || signerInfosSet.children.length === 0) {
        throw new Error('CMS SignedData contains no SignerInfo');
    }
    if (signerInfosSet.children.length !== 1) {
        throw new Error(
            `CMS SignedData must contain exactly 1 SignerInfo for PAdES, found ${signerInfosSet.children.length}`,
        );
    }

    const si = signerInfosSet.children[0]!;
    let siIdx = 0;
    const version = Number(decodeIntegerBigInt(si.children[siIdx++]!));
    const sidNode = si.children[siIdx++]!;

    let issuerDer: Buffer | undefined;
    let serialNumberDer: Buffer | undefined;
    let subjectKeyIdentifier: Buffer | undefined;
    if (sidNode.tag === TAG.SEQUENCE && sidNode.children.length >= 2) {
        issuerDer = sidNode.children[0]!.bytes;
        serialNumberDer = sidNode.children[1]!.bytes;
    } else if (sidNode.tagClass === 2 && sidNode.tagNumber === 0) {
        // RFC 5652 §5.3: subjectKeyIdentifier [0] IMPLICIT OCTET STRING
        subjectKeyIdentifier = sidNode.content;
    }

    const digestAlgNode = si.children[siIdx++]!;
    const digestAlgorithmOid = decodeOid(digestAlgNode.children[0]!);
    const digestAlgorithm = oidToHashName(digestAlgorithmOid);

    let signedAttrsRawSet: Buffer | undefined;
    let messageDigest: Buffer | undefined;
    let contentTypeAttrOid: string | undefined;
    let signingTime: Date | undefined;
    let signaturePolicyOid: string | undefined;
    let signaturePolicyHash: { hashAlg?: CmsHashAlgorithmName; hashValue: Buffer } | undefined;
    let commitmentTypeOid: string | undefined;
    let claimedRoles: string[] | undefined;
    let hasCertifiedAttributes = false;
    let hasSignedAssertions = false;
    let contentTimestampTokenDer: Buffer | undefined;
    const forbiddenPadesAttrOids: string[] = [];
    const FORBIDDEN_PADES_ATTR_OIDS = new Set<string>([
        OID.CONTENT_HINTS,
        OID.CONTENT_IDENTIFIER,
        OID.CONTENT_REFERENCE,
        OID.SIGNER_LOCATION,
    ]);
    const essCertIdV2Hashes: ParsedEssCertId[] = [];
    const essCertIdV1Hashes: ParsedEssCertId[] = [];

    if (si.children[siIdx]?.tagClass === 2 && si.children[siIdx]?.tagNumber === 0) {
        const signedAttrsNode = si.children[siIdx++]!;
        // Re-tag [0] IMPLICIT as SET (0x31) preserving exact content bytes for verification (RFC 5652 §5.4)
        signedAttrsRawSet = encodeTlv(TAG.SET, signedAttrsNode.content);
        const seenSignedAttrOids = new Set<string>();
        for (const attr of signedAttrsNode.children) {
            if (attr.children.length < 2) continue;
            const attrOid = decodeOid(attr.children[0]!);
            if (seenSignedAttrOids.has(attrOid)) {
                throw new Error(`Duplicate CMS SignedAttribute OID "${attrOid}" (forbidden by RFC 5652 §5.3)`);
            }
            seenSignedAttrOids.add(attrOid);

            const valSet = attr.children[1]!;
            const firstVal = valSet.children[0];
            if (!firstVal) continue;

            if (FORBIDDEN_PADES_ATTR_OIDS.has(attrOid)) {
                forbiddenPadesAttrOids.push(attrOid);
            }
            if (attrOid === OID.MESSAGE_DIGEST) {
                if (valSet.children.length !== 1) {
                    throw new Error('CMS message-digest attribute must have exactly 1 value (RFC 5652 §11.2)');
                }
                messageDigest = decodeOctetString(firstVal);
            } else if (attrOid === OID.CONTENT_TYPE) {
                if (valSet.children.length !== 1) {
                    throw new Error('CMS content-type attribute must have exactly 1 value (RFC 5652 §11.1)');
                }
                contentTypeAttrOid = decodeOid(firstVal);
            } else if (attrOid === OID.SIGNING_TIME) {
                try {
                    signingTime = decodeTime(firstVal);
                } catch {
                    // ignore malformed
                }
            } else if (attrOid === OID.SIGNING_CERTIFICATE_V2) {
                if (valSet.children.length !== 1) {
                    throw new Error('CMS signing-certificate-v2 attribute must have exactly 1 value');
                }
                // SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2, ... }
                const certsSeq = firstVal.children[0];
                if (certsSeq) {
                    for (const ess of certsSeq.children) {
                        if (ess.children.length === 0) continue;
                        let hashAlgorithmOid = hashNameToOid('sha256');
                        let cIdx = 0;
                        if (ess.children[0]!.tag === TAG.SEQUENCE && ess.children[0]!.children[0]?.tag === TAG.OID) {
                            hashAlgorithmOid = decodeOid(ess.children[0]!.children[0]!);
                            cIdx = 1;
                        }
                        const hashNode = ess.children[cIdx];
                        if (hashNode && hashNode.tag === TAG.OCTET_STRING) {
                            const issuerSerial = parseIssuerSerial(ess.children[cIdx + 1]);
                            essCertIdV2Hashes.push({
                                hashAlgorithmOid,
                                hashAlg: oidToHashName(hashAlgorithmOid),
                                certHash: decodeOctetString(hashNode),
                                issuerSerial,
                            });
                        }
                    }
                }
            } else if (attrOid === OID.SIGNING_CERTIFICATE) {
                const certsSeq = firstVal.children[0];
                if (certsSeq) {
                    for (const ess of certsSeq.children) {
                        if (ess.children[0]?.tag === TAG.OCTET_STRING) {
                            essCertIdV1Hashes.push({
                                hashAlgorithmOid: hashNameToOid('sha1'),
                                hashAlg: 'sha1',
                                certHash: decodeOctetString(ess.children[0]!),
                                issuerSerial: parseIssuerSerial(ess.children[1]),
                            });
                        }
                    }
                }
            } else if (attrOid === OID.SIGNATURE_POLICY_ID) {
                if (firstVal.tag === TAG.SEQUENCE && firstVal.children[0]?.tag === TAG.OID) {
                    signaturePolicyOid = decodeOid(firstVal.children[0]!);
                    const sigPolicyHashNode = firstVal.children[1];
                    if (
                        sigPolicyHashNode?.tag === TAG.SEQUENCE &&
                        sigPolicyHashNode.children.length >= 2 &&
                        sigPolicyHashNode.children[0]?.children[0]?.tag === TAG.OID &&
                        sigPolicyHashNode.children[1]?.tag === TAG.OCTET_STRING
                    ) {
                        signaturePolicyHash = {
                            hashAlg: oidToHashName(decodeOid(sigPolicyHashNode.children[0]!.children[0]!)),
                            hashValue: decodeOctetString(sigPolicyHashNode.children[1]!),
                        };
                    }
                }
            } else if (attrOid === OID.COMMITMENT_TYPE_INDICATION) {
                if (firstVal.tag === TAG.SEQUENCE && firstVal.children[0]?.tag === TAG.OID) {
                    commitmentTypeOid = decodeOid(firstVal.children[0]!);
                }
            } else if (attrOid === OID.CONTENT_TIMESTAMP) {
                contentTimestampTokenDer = firstVal.bytes;
            } else if (attrOid === OID.SIGNER_ATTRIBUTES_V2) {
                // SignerAttributesV2 ::= SEQUENCE { claimedAttributes [0] EXPLICIT SEQUENCE OF Attribute, ... }
                // Supports both DirectoryString (e.g. id-at-title 2.5.4.12) and RFC 5755 RoleSyntax (id-at-role 2.5.4.72)
                if (firstVal.tag === TAG.SEQUENCE) {
                    const roles: string[] = [];
                    for (const item of firstVal.children) {
                        if (item.tagClass === 2 && item.tagNumber === 0 && item.children[0]?.tag === TAG.SEQUENCE) {
                            for (const cAttr of item.children[0]!.children) {
                                if (cAttr.children.length < 2 || cAttr.children[1]?.tag !== TAG.SET) continue;
                                const cOid = decodeOid(cAttr.children[0]!);
                                for (const val of cAttr.children[1]!.children) {
                                    if (
                                        val.tag === TAG.UTF8_STRING ||
                                        val.tag === TAG.PRINTABLE_STRING ||
                                        val.tag === TAG.IA5_STRING
                                    ) {
                                        roles.push(val.content.toString('utf8'));
                                    } else if (cOid === OID.CLAIMED_ROLE_ATTR && val.tag === TAG.SEQUENCE) {
                                        // RoleSyntax ::= SEQUENCE { roleAuthority [0] OPTIONAL, roleName [1] GeneralName }
                                        for (const rf of val.children) {
                                            if (rf.tagClass === 2 && rf.tagNumber === 1) {
                                                const gn = rf.children[0] ?? rf;
                                                if (gn.content.length > 0) {
                                                    roles.push(gn.content.toString('utf8'));
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } else if (
                            item.tagClass === 2 &&
                            item.tagNumber === 1 &&
                            item.children[0]?.tag === TAG.SEQUENCE &&
                            item.children[0]!.children.length > 0 &&
                            item.children[0]!.children.every(
                                (c) => c.tagClass === 2 && (c.tagNumber === 0 || c.tagNumber === 1),
                            )
                        ) {
                            hasCertifiedAttributes = true;
                        } else if (
                            item.tagClass === 2 &&
                            item.tagNumber === 2 &&
                            item.children[0]?.tag === TAG.SEQUENCE &&
                            item.children[0]!.children.length > 0 &&
                            item.children[0]!.children.every(
                                (c) =>
                                    c.tag === TAG.SEQUENCE &&
                                    c.children.length >= 2 &&
                                    c.children[0]!.tag === TAG.OID,
                            )
                        ) {
                            hasSignedAssertions = true;
                        }
                    }
                    if (roles.length > 0) claimedRoles = roles;
                }
            }
        }
    }

    const sigAlgNode = si.children[siIdx++]!;
    const signatureAlgorithmOid = decodeOid(sigAlgNode.children[0]!);
    const signatureAlgorithmParams = sigAlgNode.children[1];
    const signatureValue = decodeOctetString(si.children[siIdx++]!);

    let signatureTimestampTokenDer: Buffer | undefined;
    let hasSignaturePolicyStore = false;
    let signaturePolicyStore:
        | { oid?: string; uri?: string; document?: Buffer; localUri?: string; malformed?: boolean }
        | undefined;
    if (si.children[siIdx]?.tagClass === 2 && si.children[siIdx]?.tagNumber === 1) {
        const unsignedAttrsNode = si.children[siIdx++]!;
        for (const attr of unsignedAttrsNode.children) {
            if (attr.children.length < 2) continue;
            const attrOid = decodeOid(attr.children[0]!);
            const valSet = attr.children[1]!;
            if (attrOid === OID.SIGNATURE_TIMESTAMP_TOKEN && valSet.children[0]) {
                signatureTimestampTokenDer = valSet.children[0]!.bytes;
            } else if (attrOid === OID.SIGNATURE_POLICY_STORE) {
                // ETSI EN 319 122-1 §5.2.9: at most one signature-policy-store attribute with exactly one value
                if (hasSignaturePolicyStore) {
                    throw new Error(
                        'Duplicate CMS SignaturePolicyStore unsigned attribute (forbidden by ETSI EN 319 122-1 §5.2.9)',
                    );
                }
                if (valSet.children.length !== 1) {
                    throw new Error(
                        'CMS SignaturePolicyStore unsigned attribute must have exactly 1 value (ETSI EN 319 122-1 §5.2.9)',
                    );
                }
                hasSignaturePolicyStore = true;
                const storeSeq = valSet.children[0]!;
                if (storeSeq.tag === TAG.SEQUENCE && storeSeq.children.length === 2) {
                    const specNode = storeSeq.children[0]!;
                    const docNode = storeSeq.children[1]!;
                    const oid = specNode.tag === TAG.OID ? decodeOid(specNode) : undefined;
                    const uri =
                        specNode.tag === TAG.IA5_STRING ? specNode.content.toString('ascii') : undefined;
                    const document =
                        docNode.tag === TAG.OCTET_STRING ? decodeOctetString(docNode) : undefined;
                    const localUri =
                        docNode.tag === TAG.IA5_STRING ? docNode.content.toString('ascii') : undefined;
                    const validSpec = oid !== undefined || uri !== undefined;
                    const validDoc = document !== undefined || localUri !== undefined;
                    signaturePolicyStore = {
                        oid,
                        uri,
                        document,
                        localUri,
                        malformed: !validSpec || !validDoc,
                    };
                } else {
                    signaturePolicyStore = { malformed: true };
                }
            }
        }
    }

    // Match signer certificate strictly by IssuerAndSerialNumber or SubjectKeyIdentifier
    let signerCertificate: ParsedCertificate | undefined;
    if (issuerDer && serialNumberDer) {
        signerCertificate = certificates.find(
            (c) => c.issuerDer.equals(issuerDer) && c.serialNumberDer.equals(serialNumberDer),
        );
    } else if (subjectKeyIdentifier) {
        signerCertificate = certificates.find(
            (c) => c.subjectKeyIdentifier && c.subjectKeyIdentifier.equals(subjectKeyIdentifier),
        );
    }

    return {
        contentTypeOid,
        encapContentTypeOid,
        encapContent,
        certificates,
        hasCrls,
        signerInfo: {
            version,
            issuerDer,
            serialNumberDer,
            subjectKeyIdentifier,
            digestAlgorithmOid,
            digestAlgorithm,
            signatureAlgorithmOid,
            signatureAlgorithmParams,
            signatureValue,
            signedAttrsRawSet,
            messageDigest,
            contentTypeAttrOid,
            signingTime,
            forbiddenPadesAttrOids,
            signaturePolicyOid,
            signaturePolicyHash,
            commitmentTypeOid,
            claimedRoles,
            hasCertifiedAttributes: hasCertifiedAttributes || undefined,
            hasSignedAssertions: hasSignedAssertions || undefined,
            contentTimestampTokenDer,
            hasSignaturePolicyStore: hasSignaturePolicyStore || undefined,
            signaturePolicyStore,
            essCertIdV2Hashes,
            essCertIdV1Hashes,
            signatureTimestampTokenDer,
        },
        signerCertificate,
    };
}

/**
 * Computes a CMS digest (supports SHA-1/256/384/512 and SHAKE256-512 per RFC 8419 §3.2).
 */
export function computeCmsDigest(alg: CmsHashAlgorithmName, data: Buffer): Buffer {
    if (alg === 'shake256') {
        return createHash('shake256', { outputLength: 64 }).update(data).digest();
    }
    return createHash(alg).update(data).digest();
}

/**
 * Validates that CMS signatureAlgorithm OID is compatible with the public key type and digestAlgorithm.
 */
function isSignatureAlgorithmConsistent(
    sigAlgOid: string,
    digestAlg: CmsHashAlgorithmName,
    keyType: string | undefined,
): boolean {
    switch (sigAlgOid) {
        case OID.RSA_ENCRYPTION:
            return keyType === 'rsa' && digestAlg !== 'shake256';
        case OID.SHA1_WITH_RSA:
            return keyType === 'rsa' && digestAlg === 'sha1';
        case OID.SHA256_WITH_RSA:
            return keyType === 'rsa' && digestAlg === 'sha256';
        case OID.SHA384_WITH_RSA:
            return keyType === 'rsa' && digestAlg === 'sha384';
        case OID.SHA512_WITH_RSA:
            return keyType === 'rsa' && digestAlg === 'sha512';
        case OID.RSASSA_PKCS1V15_WITH_SHA3_256:
            return keyType === 'rsa' && digestAlg === 'sha3-256';
        case OID.RSASSA_PKCS1V15_WITH_SHA3_384:
            return keyType === 'rsa' && digestAlg === 'sha3-384';
        case OID.RSASSA_PKCS1V15_WITH_SHA3_512:
            return keyType === 'rsa' && digestAlg === 'sha3-512';
        case OID.RSASSA_PSS:
            return (keyType === 'rsa' || keyType === 'rsa-pss') && digestAlg !== 'shake256';
        case OID.EC_PUBLIC_KEY:
            return keyType === 'ec' && digestAlg !== 'shake256';
        case OID.ECDSA_WITH_SHA256:
            return keyType === 'ec' && digestAlg === 'sha256';
        case OID.ECDSA_WITH_SHA384:
            return keyType === 'ec' && digestAlg === 'sha384';
        case OID.ECDSA_WITH_SHA512:
            return keyType === 'ec' && digestAlg === 'sha512';
        case OID.ECDSA_WITH_SHA3_256:
            return keyType === 'ec' && digestAlg === 'sha3-256';
        case OID.ECDSA_WITH_SHA3_384:
            return keyType === 'ec' && digestAlg === 'sha3-384';
        case OID.ECDSA_WITH_SHA3_512:
            return keyType === 'ec' && digestAlg === 'sha3-512';
        case OID.ED25519:
            // RFC 8419 §3.1: Ed25519 MUST use SHA-512
            return keyType === 'ed25519' && digestAlg === 'sha512';
        case OID.ED448:
            // RFC 8419 §3.2: Ed448 MUST use SHAKE256
            return keyType === 'ed448' && digestAlg === 'shake256';
        default:
            return false;
    }
}

/**
 * Checks whether a certificate's public key meets modern minimum strength requirements
 * (RSA >= 2048 bits, EC curve >= 256 bits, or Ed25519/Ed448).
 */
export function isPublicKeyStrongEnough(cert: ParsedCertificate): boolean {
    const pubKey = cert.x509.publicKey;
    const keyType = pubKey.asymmetricKeyType;
    if (keyType === 'ed25519' || keyType === 'ed448') {
        return true;
    }
    const details = pubKey.asymmetricKeyDetails;
    if (keyType === 'rsa' || keyType === 'rsa-pss') {
        return (details?.modulusLength ?? 0) >= 2048;
    }
    if (keyType === 'ec') {
        const curve = details?.namedCurve ?? '';
        // Reject curves smaller than 256 bits (e.g., secp192r1, secp224r1)
        return (
            curve === 'prime256v1' ||
            curve === 'P-256' ||
            curve === 'secp256k1' ||
            curve === 'secp384r1' ||
            curve === 'P-384' ||
            curve === 'secp521r1' ||
            curve === 'P-521' ||
            curve === 'brainpoolP256r1' ||
            curve === 'brainpoolP384r1' ||
            curve === 'brainpoolP512r1'
        );
    }
    return false;
}

/**
 * Verifies the cryptographic signature of a parsed CMS SignedData against its signer certificate.
 */
export function verifyCmsCrypto(
    parsed: ParsedCmsSignedData,
    detachedContent?: Buffer,
    options?: { allowWeakAlgorithms?: boolean },
): boolean {
    return checkCmsCrypto(parsed, detachedContent, options) === true;
}

/** A boolean means Node actually verified the signature; other results are preconditions. */
export function checkCmsCrypto(
    parsed: ParsedCmsSignedData,
    detachedContent?: Buffer,
    options?: { allowWeakAlgorithms?: boolean },
): boolean | 'policy' | 'format' {
    const cert = parsed.signerCertificate;
    const si = parsed.signerInfo;
    if (!cert || !si.digestAlgorithm) {
        return 'format';
    }

    if (!options?.allowWeakAlgorithms) {
        if (si.digestAlgorithm === 'sha1' || si.signatureAlgorithmOid === OID.SHA1_WITH_RSA) {
            return 'policy';
        }
        if (!isPublicKeyStrongEnough(cert)) {
            return 'policy';
        }
    }

    const pubKey = cert.x509.publicKey;
    if (!isSignatureAlgorithmConsistent(si.signatureAlgorithmOid, si.digestAlgorithm, pubKey.asymmetricKeyType)) {
        return 'format';
    }

    // RFC 5652 §11.1: when signedAttrs are present, content-type attribute MUST match encapContentInfo.eContentType
    if (si.signedAttrsRawSet && si.contentTypeAttrOid !== parsed.encapContentTypeOid) {
        return 'format';
    }

    const dataToVerify = si.signedAttrsRawSet ?? parsed.encapContent ?? detachedContent;
    if (!dataToVerify) {
        return 'format';
    }

    if (si.signatureAlgorithmOid === OID.ED25519 || si.signatureAlgorithmOid === OID.ED448) {
        // RFC 8419: PureEdDSA signs the raw SignedAttributes DER directly (digest algorithm = null in Node crypto.verify)
        return cryptoVerify(null, dataToVerify, pubKey, si.signatureValue);
    }

    if (si.signatureAlgorithmOid === OID.RSASSA_PSS) {
        let saltLength = 20; // RFC 4055 §3.1 default saltLength when omitted
        let pssHashAlg: CmsHashAlgorithmName = 'sha1'; // RFC 4055 default when omitted
        let mgfHashAlg: CmsHashAlgorithmName = 'sha1'; // RFC 4055 default when omitted
        if (si.signatureAlgorithmParams?.tag === TAG.SEQUENCE) {
            for (const p of si.signatureAlgorithmParams.children) {
                if (p.tagClass === 2 && p.tagNumber === 0 && p.children[0]?.children[0]) {
                    const parsedHash = oidToHashName(decodeOid(p.children[0]!.children[0]!));
                    if (!parsedHash) return 'format';
                    pssHashAlg = parsedHash;
                } else if (p.tagClass === 2 && p.tagNumber === 1 && p.children[0]?.children[0]) {
                    const mgfOid = decodeOid(p.children[0]!.children[0]!);
                    if (mgfOid !== OID.MGF1) return 'format';
                    const mgfParam = p.children[0]!.children[1];
                    if (mgfParam?.tag === TAG.SEQUENCE && mgfParam.children[0]) {
                        const parsedMgfHash = oidToHashName(decodeOid(mgfParam.children[0]!));
                        if (!parsedMgfHash) return 'format';
                        mgfHashAlg = parsedMgfHash;
                    }
                } else if (p.tagClass === 2 && p.tagNumber === 2 && p.children[0]) {
                    const parsedSalt = Number(decodeIntegerBigInt(p.children[0]!));
                    if (!Number.isSafeInteger(parsedSalt) || parsedSalt < 0) {
                        return 'format';
                    }
                    saltLength = parsedSalt;
                }
            }
        }
        if (pssHashAlg !== si.digestAlgorithm || mgfHashAlg !== si.digestAlgorithm) {
            return 'format';
        }
        return cryptoVerify(
            si.digestAlgorithm,
            dataToVerify,
            {
                key: pubKey,
                padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
                saltLength,
            },
            si.signatureValue,
        );
    }

    return cryptoVerify(si.digestAlgorithm, dataToVerify, pubKey, si.signatureValue);
}

/**
 * Verifies ESSCertIDv2 (or legacy ESSCertID) attribute against the signer certificate,
 * including optional IssuerSerial matching (RFC 5035 §4 / ETSI EN 319 142-1).
 */
export function verifyEssCertId(
    parsed: ParsedCmsSignedData,
    options?: { allowWeakAlgorithms?: boolean },
): boolean {
    const cert = parsed.signerCertificate;
    if (!cert) return false;
    const { essCertIdV2Hashes, essCertIdV1Hashes } = parsed.signerInfo;

    const matchesIssuerSerial = (entry: ParsedEssCertId): boolean => {
        if (!entry.issuerSerial) return true;
        if (!entry.issuerSerial.issuerDer || !entry.issuerSerial.serialNumberDer) {
            return false;
        }
        return (
            entry.issuerSerial.issuerDer.equals(cert.issuerDer) &&
            entry.issuerSerial.serialNumberDer.equals(cert.serialNumberDer)
        );
    };

    if (essCertIdV2Hashes.length > 0) {
        const first = essCertIdV2Hashes[0]!;
        if (!first.hashAlg) return false;
        if (!options?.allowWeakAlgorithms && first.hashAlg === 'sha1') return false;
        const expected = computeCmsDigest(first.hashAlg, cert.rawDer);
        return expected.equals(first.certHash) && matchesIssuerSerial(first);
    }
    if (essCertIdV1Hashes.length > 0) {
        if (!options?.allowWeakAlgorithms) return false;
        const first = essCertIdV1Hashes[0]!;
        const expected = createHash('sha1').update(cert.rawDer).digest();
        return expected.equals(first.certHash) && matchesIssuerSerial(first);
    }
    return false;
}

/**
 * Parses an RFC 3161 TSTInfo structure from DER bytes.
 */
export function parseTstInfo(tstInfoDer: Buffer): ParsedTstInfo {
    const seq = decodeDer(tstInfoDer);
    if (seq.tag !== TAG.SEQUENCE || seq.children.length < 5) {
        throw new Error('Invalid RFC 3161 TSTInfo structure');
    }
    const version = Number(decodeIntegerBigInt(seq.children[0]!));
    const policyOid = decodeOid(seq.children[1]!);
    const messageImprint = seq.children[2]!;
    const hashAlgorithmOid = decodeOid(messageImprint.children[0]!.children[0]!);
    const hashAlgorithm = oidToHashName(hashAlgorithmOid);
    const hashedMessage = decodeOctetString(messageImprint.children[1]!);
    const serialNumber = decodeIntegerBigInt(seq.children[3]!);
    const genTime = decodeTime(seq.children[4]!);

    const subMillis = subMillisDigits(seq.children[4]!);
    let index = 5;
    let accuracyMicros: bigint | undefined;
    if (seq.children[index]?.tag === TAG.SEQUENCE) {
        let previous = -1;
        for (const part of seq.children[index++]!.children) {
            const unit = [TAG.INTEGER, 0x80, 0x81].indexOf(part.tag);
            const value = decodeIntegerBigInt(part);
            if (unit <= previous || !part.content.length || value < 0n || (unit > 0 && (value < 1n || value > 999n))) {
                throw new Error('Invalid RFC 3161 Accuracy');
            }
            previous = unit;
            accuracyMicros = (accuracyMicros ?? 0n) + value * [1000000n, 1000n, 1n][unit]!;
        }
    }
    let ordering = false;
    if (seq.children[index]?.tag === TAG.BOOLEAN) {
        const flag = seq.children[index++]!.content;
        if (flag.length !== 1 || (flag[0] !== 0 && flag[0] !== 0xff)) throw new Error('Invalid RFC 3161 ordering');
        ordering = flag[0] === 0xff;
    }
    const nonce = seq.children[index]?.tag === TAG.INTEGER ? decodeIntegerBigInt(seq.children[index++]!) : undefined;
    if (seq.children.slice(index).some(child => child.tagClass !== 2)) {
        throw new Error('Unexpected RFC 3161 TSTInfo field');
    }

    return {
        version,
        policyOid,
        hashAlgorithmOid,
        hashAlgorithm,
        hashedMessage,
        serialNumber,
        genTime,
        subMillis,
        accuracyMicros,
        ordering,
        nonce,
    };
}

/**
 * Verifies an RFC 3161 TimeStampToken (DER CMS SignedData) against the expected message data.
 * Enforces RFC 3161 §2.3 (TSA id-kp-timeStamping EKU) and optional §2.4.2 nonce/hash/policy matching.
 */
export function verifyTimestampToken(
    tokenDer: Buffer,
    expectedData: Buffer,
    options?: {
        expectedNonce?: bigint;
        isPreHashed?: boolean;
        expectedHashAlgorithm?: CmsHashAlgorithmName;
        expectedPolicyOid?: string;
        allowWeakAlgorithms?: boolean;
    },
): {
    valid: boolean;
    tstInfo?: ParsedTstInfo;
    tsaCert?: ParsedCertificate;
    error?: string;
    ekuNotCritical?: boolean;
    failedCheck?: 'digest' | 'signature' | 'policy';
} {
    try {
        const cms = parseCmsSignedData(tokenDer);
        if (cms.encapContentTypeOid !== OID.TST_INFO || !cms.encapContent) {
            return { valid: false, error: 'Timestamp token does not encapsulate TSTInfo' };
        }

        const tstInfo = parseTstInfo(cms.encapContent);
        if (!tstInfo.hashAlgorithm) {
            return {
                valid: false,
                tstInfo,
                error: `Unsupported timestamp hash OID: ${tstInfo.hashAlgorithmOid}`,
            };
        }

        if (!options?.allowWeakAlgorithms && tstInfo.hashAlgorithm === 'sha1') {
            return {
                valid: false,
                tstInfo,
                tsaCert: cms.signerCertificate,
                error: 'Timestamp uses weak SHA-1 hash algorithm (rejected by default)',
            };
        }

        if (options?.expectedHashAlgorithm && tstInfo.hashAlgorithm !== options.expectedHashAlgorithm) {
            return {
                valid: false,
                tstInfo,
                tsaCert: cms.signerCertificate,
                error: `Timestamp hash algorithm mismatch: expected ${options.expectedHashAlgorithm}, got ${tstInfo.hashAlgorithm}`,
            };
        }

        if (options?.expectedPolicyOid && tstInfo.policyOid !== options.expectedPolicyOid) {
            return {
                valid: false,
                tstInfo,
                tsaCert: cms.signerCertificate,
                error: `Timestamp policy OID mismatch: expected ${options.expectedPolicyOid}, got ${tstInfo.policyOid}`,
            };
        }

        // 1. Check messageImprint against expectedData (raw or pre-hashed)
        const actualImprint = options?.isPreHashed
            ? expectedData
            : computeCmsDigest(tstInfo.hashAlgorithm, expectedData);
        if (!actualImprint.equals(tstInfo.hashedMessage)) {
            return {
                valid: false,
                tstInfo,
                tsaCert: cms.signerCertificate,
                failedCheck: 'digest',
                error: 'Timestamp messageImprint does not match hashed data',
            };
        }

        // 2. Check RFC 3161 §2.4.2 nonce if expected
        if (options?.expectedNonce !== undefined) {
            if (tstInfo.nonce === undefined || tstInfo.nonce !== options.expectedNonce) {
                return {
                    valid: false,
                    tstInfo,
                    tsaCert: cms.signerCertificate,
                    error: 'Timestamp nonce does not match requested nonce (RFC 3161 §2.4.2)',
                };
            }
        }

        // 3. Check RFC 3161 §2.3 TSA ExtendedKeyUsage id-kp-timeStamping
        if (
            cms.signerCertificate &&
            !cms.signerCertificate.extendedKeyUsage.includes(OID.EKU_TIME_STAMPING)
        ) {
            return {
                valid: false,
                tstInfo,
                tsaCert: cms.signerCertificate,
                error: 'TSA certificate lacks required id-kp-timeStamping ExtendedKeyUsage (RFC 3161 §2.3)',
            };
        }

        // 4. Check CMS messageDigest over encapContent (TSTInfo) — mandatory when signedAttrs are present (RFC 5652 §5.3)
        if (cms.signerInfo.signedAttrsRawSet) {
            if (!cms.signerInfo.messageDigest || !cms.signerInfo.digestAlgorithm) {
                return {
                    valid: false,
                    tstInfo,
                    tsaCert: cms.signerCertificate,
                    error: 'Timestamp CMS SignedAttributes missing required messageDigest',
                };
            }
            const tstDigest = computeCmsDigest(cms.signerInfo.digestAlgorithm, cms.encapContent);
            if (!tstDigest.equals(cms.signerInfo.messageDigest)) {
                return {
                    valid: false,
                    tstInfo,
                    tsaCert: cms.signerCertificate,
                    failedCheck: 'digest',
                    error: 'Timestamp CMS messageDigest does not match TSTInfo',
                };
            }
        }

        // 5. RFC 3161 §2.4.1 / RFC 5816: TSA TimeStampToken MUST carry signing-certificate (v1) or signing-certificate-v2
        const hasEssAttr =
            cms.signerInfo.essCertIdV2Hashes.length > 0 || cms.signerInfo.essCertIdV1Hashes.length > 0;
        if (!hasEssAttr) {
            return {
                valid: false,
                tstInfo,
                tsaCert: cms.signerCertificate,
                error: 'Timestamp token is missing required signing-certificate / signing-certificate-v2 attribute (RFC 3161 §2.4.1)',
            };
        }
        // RFC 5816 allows ESSCertID v1 (SHA-1 cert identifier) on TSA tokens
        if (!verifyEssCertId(cms, { allowWeakAlgorithms: true })) {
            return {
                valid: false,
                tstInfo,
                tsaCert: cms.signerCertificate,
                error: 'Timestamp ESSCertIDv2/ESSCertID does not match TSA certificate',
            };
        }

        // 6. Check cryptographic signature of TSA
        const cryptoOk = checkCmsCrypto(cms, undefined, {
            allowWeakAlgorithms: options?.allowWeakAlgorithms,
        });
        if (cryptoOk !== true) {
            return {
                valid: false,
                tstInfo,
                tsaCert: cms.signerCertificate,
                failedCheck: cryptoOk === false ? 'signature' : cryptoOk === 'policy' ? 'policy' : undefined,
                error: cryptoOk === 'policy' ? 'Timestamp algorithm or key rejected by policy'
                    : cryptoOk === 'format' ? 'Invalid timestamp CMS signature parameters'
                    : 'Timestamp cryptographic signature verification failed',
            };
        }

        return {
            valid: true,
            tstInfo,
            tsaCert: cms.signerCertificate,
            ekuNotCritical: Boolean(cms.signerCertificate && !cms.signerCertificate.extendedKeyUsageCritical),
        };
    } catch (err) {
        return {
            valid: false,
            error: err instanceof Error ? err.message : String(err),
        };
    }
}
