import {
    TAG,
    decodeDer,
    encodeAlgorithmIdentifier,
    encodeContext,
    encodeInteger,
    encodeOctetString,
    encodeOid,
    encodeSequence,
    encodeSet,
    encodeTlv,
    encodeUtf8String,
} from '../asn1/der.js';
import { OID, hashByteLength, hashNameToOid, type CmsHashAlgorithmName } from '../asn1/oids.js';
import { buildEssCertIdV2, parseCertificate, type ParsedCertificate } from '../asn1/x509.js';
import { PadesError } from '../errors.js';
import type {
    CommitmentType,
    SignatureAlgorithm,
    SignaturePolicyOptions,
    SignaturePolicyStoreOptions,
    Signer,
    SignerAttributesOptions,
} from '../pades/types.js';
import { computeCmsDigest, parseCmsSignedData, verifyCmsCrypto } from './parser.js';

export interface BuildPadesCmsOptions {
    /** Digest of the PDF ByteRange bytes */
    documentDigest: Buffer;
    /** Hash algorithm used to compute documentDigest */
    hashAlgorithm: CmsHashAlgorithmName;
    /** Custom asynchronous signer */
    signer: Signer;
    /** Optional pre-parsed signer certificate (avoids calling signer.getCertificate() twice) */
    signerCert?: ParsedCertificate;
    /**
     * SignerIdentifier format in CMS SignerInfo (RFC 5652 §5.3).
     * Defaults to 'issuerAndSerialNumber' (version 1).
     * 'subjectKeyIdentifier' uses SignerInfo version 3 (requires SKI extension on certificate).
     */
    signerIdentifier?: 'issuerAndSerialNumber' | 'subjectKeyIdentifier';
    /** Optional callback to obtain an RFC 3161 timestamp token over the signature value (PAdES B-T) */
    getSignatureTimestamp?: (signatureValue: Buffer) => Promise<Buffer>;
}

export interface BuildPadesCmsResult {
    /** DER-encoded CMS ContentInfo(SignedData) */
    cmsDer: Buffer;
    /** Raw signature value bytes (used for VRI key calculation and timestamping) */
    signatureValue: Buffer;
    /** Parsed signer certificate */
    signerCert: ParsedCertificate;
    /** All embedded certificates (signer + chain), DER encoded */
    embeddedCertsDer: Buffer[];
}

export function inferSignatureAlgorithm(cert: ParsedCertificate): SignatureAlgorithm {
    const keyType = cert.x509.publicKey.asymmetricKeyType;
    if (keyType === 'ec') return 'ecdsa';
    if (keyType === 'rsa-pss') return 'rsa-pss';
    if (keyType === 'rsa') return 'rsa-pkcs1v15';
    if (keyType === 'ed25519') return 'ed25519';
    if (keyType === 'ed448') return 'ed448';
    throw new PadesError(`Unsupported signer certificate public key type: ${String(keyType)}`, {
        code: 'UNSUPPORTED_ALGORITHM',
    });
}

function encodeSignatureAlgorithmIdentifier(
    sigAlg: SignatureAlgorithm,
    hashAlg: CmsHashAlgorithmName,
    pssSaltLength?: number,
): { der: Buffer; oid: string; paramsDer?: Buffer } {
    if (sigAlg === 'ed25519') {
        // RFC 8419 §3.1: Ed25519 AlgorithmIdentifier MUST omit parameters
        return { der: encodeAlgorithmIdentifier(OID.ED25519, null), oid: OID.ED25519 };
    }
    if (sigAlg === 'ed448') {
        // RFC 8419 §3.2: Ed448 AlgorithmIdentifier MUST omit parameters
        return { der: encodeAlgorithmIdentifier(OID.ED448, null), oid: OID.ED448 };
    }
    if (sigAlg === 'rsa-pkcs1v15') {
        let oid: string;
        switch (hashAlg) {
            case 'sha256':
                oid = OID.SHA256_WITH_RSA;
                break;
            case 'sha384':
                oid = OID.SHA384_WITH_RSA;
                break;
            case 'sha512':
                oid = OID.SHA512_WITH_RSA;
                break;
            case 'sha3-256':
                oid = OID.RSASSA_PKCS1V15_WITH_SHA3_256;
                break;
            case 'sha3-384':
                oid = OID.RSASSA_PKCS1V15_WITH_SHA3_384;
                break;
            case 'sha3-512':
                oid = OID.RSASSA_PKCS1V15_WITH_SHA3_512;
                break;
            default:
                throw new PadesError(`Unsupported hashAlgorithm "${hashAlg}" for rsa-pkcs1v15`, {
                    code: 'UNSUPPORTED_ALGORITHM',
                });
        }
        return { der: encodeAlgorithmIdentifier(oid), oid };
    }

    if (sigAlg === 'ecdsa') {
        let oid: string;
        switch (hashAlg) {
            case 'sha256':
                oid = OID.ECDSA_WITH_SHA256;
                break;
            case 'sha384':
                oid = OID.ECDSA_WITH_SHA384;
                break;
            case 'sha512':
                oid = OID.ECDSA_WITH_SHA512;
                break;
            case 'sha3-256':
                oid = OID.ECDSA_WITH_SHA3_256;
                break;
            case 'sha3-384':
                oid = OID.ECDSA_WITH_SHA3_384;
                break;
            case 'sha3-512':
                oid = OID.ECDSA_WITH_SHA3_512;
                break;
            default:
                throw new PadesError(`Unsupported hashAlgorithm "${hashAlg}" for ecdsa`, {
                    code: 'UNSUPPORTED_ALGORITHM',
                });
        }
        // RFC 5754 / RFC 3279 / NIST: ECDSA AlgorithmIdentifier parameters MUST be omitted
        return { der: encodeAlgorithmIdentifier(oid, null), oid };
    }

    if (hashAlg === 'shake256' || hashAlg === 'sha1') {
        throw new PadesError(`Unsupported hashAlgorithm "${hashAlg}" for rsa-pss`, {
            code: 'UNSUPPORTED_ALGORITHM',
        });
    }

    // RSA-PSS (RFC 4055 / RFC 8017): omit [2] saltLength when equal to ASN.1 DEFAULT (20) per DER rules
    const hashOid = hashNameToOid(hashAlg);
    const hashAlgId = encodeAlgorithmIdentifier(hashOid);
    const mgf1AlgId = encodeAlgorithmIdentifier(OID.MGF1, hashAlgId);
    const saltLen = pssSaltLength ?? hashByteLength(hashAlg);
    const pssFields: Buffer[] = [
        encodeContext(0, hashAlgId, true),
        encodeContext(1, mgf1AlgId, true),
    ];
    if (saltLen !== 20) {
        pssFields.push(encodeContext(2, encodeInteger(saltLen), true));
    }
    const pssParams = encodeSequence(pssFields);
    return {
        der: encodeAlgorithmIdentifier(OID.RSASSA_PSS, pssParams),
        oid: OID.RSASSA_PSS,
        paramsDer: pssParams,
    };
}

function encodeAttribute(oid: string, values: Buffer[]): Buffer {
    return encodeSequence([encodeOid(oid), encodeSet(values)]);
}

const COMMITMENT_TYPE_OIDS: Record<string, string> = {
    proofOfOrigin: OID.COMMITMENT_PROOF_OF_ORIGIN,
    proofOfReceipt: OID.COMMITMENT_PROOF_OF_RECEIPT,
    proofOfDelivery: OID.COMMITMENT_PROOF_OF_DELIVERY,
    proofOfSender: OID.COMMITMENT_PROOF_OF_SENDER,
    proofOfApproval: OID.COMMITMENT_PROOF_OF_APPROVAL,
    proofOfCreation: OID.COMMITMENT_PROOF_OF_CREATION,
};

function resolveCommitmentTypeOid(commitment: CommitmentType): string {
    return COMMITMENT_TYPE_OIDS[commitment] ?? commitment;
}

/**
 * Encodes RFC 5126 / ETSI EN 319 122-1 SignaturePolicyId (PAdES-EPES).
 */
function encodeSignaturePolicyAttribute(policy: SignaturePolicyOptions): Buffer {
    const policyHashAlg = policy.hashAlgorithm ?? 'sha256';
    const expectedLen = hashByteLength(policyHashAlg);
    if (!Buffer.isBuffer(policy.hashValue) || policy.hashValue.length !== expectedLen) {
        throw new PadesError(
            `signaturePolicy.hashValue length (${policy.hashValue?.length ?? 0}) does not match ${policyHashAlg} (${expectedLen} bytes)`,
            { code: 'CONFIGURATION_ERROR' },
        );
    }
    const sigPolicyHash = encodeSequence([
        encodeAlgorithmIdentifier(hashNameToOid(policyHashAlg), null),
        encodeOctetString(policy.hashValue),
    ]);
    const fields: Buffer[] = [encodeOid(policy.oid), sigPolicyHash];
    const qualifiers: Buffer[] = [];
    if (policy.qualifierUri !== undefined) {
        // IA5String must contain only 7-bit ASCII characters (0x00..0x7F)
        for (let i = 0; i < policy.qualifierUri.length; i++) {
            if (policy.qualifierUri.charCodeAt(i) > 0x7f) {
                throw new PadesError(
                    'signaturePolicy.qualifierUri must be a 7-bit ASCII URI (IA5String)',
                    { code: 'CONFIGURATION_ERROR' },
                );
            }
        }
        qualifiers.push(
            encodeSequence([
                encodeOid(OID.SIGNATURE_POLICY_SPURI),
                encodeTlv(TAG.IA5_STRING, Buffer.from(policy.qualifierUri, 'ascii')),
            ]),
        );
    }
    if (policy.userNotice !== undefined) {
        // SPUserNotice ::= SEQUENCE { noticeRef NoticeReference OPTIONAL, explicitText DisplayText OPTIONAL }
        // DisplayText ::= CHOICE { utf8String UTF8String (SIZE (1..200)) } (RFC 5126 §5.8.1)
        const noticeLen = [...policy.userNotice].length;
        if (noticeLen < 1 || noticeLen > 200) {
            throw new PadesError(
                `signaturePolicy.userNotice must be between 1 and 200 characters (got ${noticeLen})`,
                { code: 'CONFIGURATION_ERROR' },
            );
        }
        const spUserNotice = encodeSequence([encodeUtf8String(policy.userNotice)]);
        qualifiers.push(encodeSequence([encodeOid(OID.SIGNATURE_POLICY_USER_NOTICE), spUserNotice]));
    }
    if (qualifiers.length > 0) {
        fields.push(encodeSequence(qualifiers));
    }
    return encodeAttribute(OID.SIGNATURE_POLICY_ID, [encodeSequence(fields)]);
}

/**
 * Encodes RFC 5126 / ETSI EN 319 122-1 CommitmentTypeIndication.
 */
function encodeCommitmentTypeAttribute(commitment: CommitmentType): Buffer {
    const oid = resolveCommitmentTypeOid(commitment);
    return encodeAttribute(OID.COMMITMENT_TYPE_INDICATION, [encodeSequence([encodeOid(oid)])]);
}

/**
 * Encodes ETSI EN 319 122-1 §5.2.6.1 SignerAttributesV2 (`0.4.0.19122.1.1`).
 * Supports claimedAttributes [0] EXPLICIT, certifiedAttributesV2 [1] EXPLICIT, and signedAssertions [2] EXPLICIT.
 */
function encodeSignerAttributesV2(attrs: SignerAttributesOptions): Buffer | undefined {
    const fields: Buffer[] = [];
    const roles = attrs.claimedRoles?.filter((r) => r.length > 0) ?? [];
    if (roles.length > 0) {
        const claimedAttr = encodeAttribute(
            OID.TITLE_ATTR,
            roles.map((r) => encodeUtf8String(r)),
        );
        fields.push(encodeContext(0, encodeSequence([claimedAttr]), true));
    }
    const certAttrs = attrs.certifiedAttributesDer ?? [];
    if (certAttrs.length > 0) {
        for (const buf of certAttrs) {
            try {
                // ETSI EN 319 122-1 §5.2.6.1: CertifiedAttributeChoice ::= CHOICE { attrCert [0] IMPLICIT, otherAttrCert [1] IMPLICIT }
                const node = decodeDer(buf);
                if (
                    node.end !== buf.length ||
                    node.tagClass !== 2 ||
                    (node.tagNumber !== 0 && node.tagNumber !== 1)
                ) {
                    throw new Error('invalid CertifiedAttributeChoice');
                }
            } catch {
                throw new PadesError(
                    'signerAttributes.certifiedAttributesDer entries must be valid CertifiedAttributeChoice ([0] or [1]) DER structures',
                    { code: 'CONFIGURATION_ERROR' },
                );
            }
        }
        fields.push(encodeContext(1, encodeSequence(certAttrs), true));
    }
    const assertions = attrs.signedAssertionsDer ?? [];
    if (assertions.length > 0) {
        for (const buf of assertions) {
            try {
                // ETSI EN 319 122-1 §5.2.6.1: SignedAssertion ::= SEQUENCE { signedAssertionID OBJECT IDENTIFIER, signedAssertion ANY }
                const node = decodeDer(buf);
                if (
                    node.end !== buf.length ||
                    node.tag !== TAG.SEQUENCE ||
                    node.children.length < 2 ||
                    node.children[0]!.tag !== TAG.OID
                ) {
                    throw new Error('invalid SignedAssertion');
                }
            } catch {
                throw new PadesError(
                    'signerAttributes.signedAssertionsDer entries must be valid SignedAssertion (SEQUENCE { OID, ANY }) DER structures',
                    { code: 'CONFIGURATION_ERROR' },
                );
            }
        }
        fields.push(encodeContext(2, encodeSequence(assertions), true));
    }
    if (fields.length === 0) return undefined;
    return encodeAttribute(OID.SIGNER_ATTRIBUTES_V2, [encodeSequence(fields)]);
}

/**
 * Encodes ETSI EN 319 122-1 §5.2.9 SignaturePolicyStore (`0.4.0.19122.1.3`) unsigned attribute.
 * SPDocSpecification ::= CHOICE { oid OBJECT IDENTIFIER, uri IA5String }
 */
function encodeSignaturePolicyStoreAttribute(store: SignaturePolicyStoreOptions): Buffer {
    let spDocSpec: Buffer;
    if (store.oid !== undefined) {
        spDocSpec = encodeOid(store.oid);
    } else if (store.uri !== undefined) {
        for (let i = 0; i < store.uri.length; i++) {
            if (store.uri.charCodeAt(i) > 0x7f) {
                throw new PadesError('signaturePolicyStore.uri must be a 7-bit ASCII URI (IA5String)', {
                    code: 'CONFIGURATION_ERROR',
                });
            }
        }
        spDocSpec = encodeTlv(TAG.IA5_STRING, Buffer.from(store.uri, 'ascii'));
    } else {
        throw new PadesError('signaturePolicyStore requires either oid or uri (SPDocSpecification)', {
            code: 'CONFIGURATION_ERROR',
        });
    }
    const spDocument = encodeOctetString(store.document);
    return encodeAttribute(OID.SIGNATURE_POLICY_STORE, [encodeSequence([spDocSpec, spDocument])]);
}

/**
 * Normalizes IEEE P1363 raw ECDSA signatures (r || s, as returned by WebCrypto / Azure Key Vault / PKCS#11)
 * into ASN.1 DER SEQUENCE { r INTEGER, s INTEGER } required by CMS (RFC 5753).
 * Properly parses DER structure instead of checking only the first byte `0x30` (avoids 1-in-256 raw collisions).
 */
export function normalizeEcdsaSignatureToDer(sig: Buffer, namedCurve?: string): Buffer {
    // 1. Treat as DER only if it parses cleanly as a SEQUENCE of exactly 2 INTEGERs covering the whole buffer
    try {
        const node = decodeDer(sig);
        if (
            node.tag === TAG.SEQUENCE &&
            node.end === sig.length &&
            node.children.length === 2 &&
            node.children[0]!.tag === TAG.INTEGER &&
            node.children[1]!.tag === TAG.INTEGER
        ) {
            return sig;
        }
    } catch {
        // Not valid DER — check raw IEEE P1363 below
    }

    const curveRawLengths: Record<string, number> = {
        prime256v1: 64,
        'P-256': 64,
        secp256k1: 64,
        brainpoolP256r1: 64,
        secp384r1: 96,
        'P-384': 96,
        brainpoolP384r1: 96,
        brainpoolP512r1: 128,
        secp521r1: 132,
        'P-521': 132,
    };
    const expectedRawLen = namedCurve ? curveRawLengths[namedCurve] : undefined;
    const isKnownRawLen =
        expectedRawLen !== undefined
            ? sig.length === expectedRawLen
            : sig.length === 64 || sig.length === 96 || sig.length === 128 || sig.length === 132;

    if (isKnownRawLen) {
        const half = sig.length / 2;
        const r = sig.subarray(0, half);
        const s = sig.subarray(half);
        return encodeSequence([encodeInteger(r), encodeInteger(s)]);
    }
    return sig;
}

export interface PreparePadesCmsOptions {
    /** Digest of the PDF ByteRange bytes */
    documentDigest: Buffer;
    /** Hash algorithm used to compute documentDigest */
    hashAlgorithm: CmsHashAlgorithmName;
    /** Parsed signer leaf certificate */
    signerCert: ParsedCertificate;
    /** Signature algorithm (inferred from certificate public key if omitted) */
    signatureAlgorithm?: SignatureAlgorithm;
    /** Optional RSA-PSS salt length in bytes */
    pssSaltLength?: number;
    /** Optional ETSI EN 319 142-1 signature-policy-identifier (PAdES-EPES) */
    signaturePolicy?: SignaturePolicyOptions;
    /** Optional ETSI EN 319 142-1 commitment-type-indication */
    commitmentType?: CommitmentType;
    /** Optional ETSI EN 319 122-1 signer-attributes-v2 (claimed roles) */
    signerAttributes?: SignerAttributesOptions;
    /** Optional pre-computed RFC 3161 content-time-stamp token DER */
    contentTimestampTokenDer?: Buffer;
}

export interface PreparedPadesCms {
    signerCert: ParsedCertificate;
    hashAlgorithm: CmsHashAlgorithmName;
    signatureAlgorithm: SignatureAlgorithm;
    signatureAlgorithmOid: string;
    signatureAlgorithmParamsDer?: Buffer;
    pssSaltLength?: number;
    digestAlgId: Buffer;
    sigAlgId: Buffer;
    signedAttrsSetDer: Buffer;
    signedAttrsImplicit0: Buffer;
    digest: Buffer;
    digestInfoDer: Buffer;
}

export interface AssemblePadesCmsOptions {
    signerCert: ParsedCertificate;
    hashAlgorithm: CmsHashAlgorithmName;
    signatureAlgorithm: SignatureAlgorithm;
    pssSaltLength?: number;
    signedAttrsImplicit0: Buffer;
    signatureValue: Buffer;
    certificateChain?: Array<Buffer | string>;
    signerIdentifier?: 'issuerAndSerialNumber' | 'subjectKeyIdentifier';
    signaturePolicyStore?: SignaturePolicyStoreOptions;
    getSignatureTimestamp?: (signatureValue: Buffer) => Promise<Buffer>;
}

/**
 * Step 1 of two-phase CMS construction: deterministically builds PAdES SignedAttributes
 * (ETSI EN 319 142-1 §6.3: contentType, messageDigest, signing-certificate-v2; no signing-time)
 * and computes the exact digest and DigestInfo DER to send to a remote signer / HSM / CSC API.
 */
export function preparePadesSignedAttrs(options: PreparePadesCmsOptions): PreparedPadesCms {
    const { documentDigest, hashAlgorithm, signerCert, pssSaltLength } = options;
    const signatureAlgorithm = options.signatureAlgorithm ?? inferSignatureAlgorithm(signerCert);
    // Validate early that requested signatureAlgorithm matches the certificate public key type
    const pubKeyType = signerCert.x509.publicKey.asymmetricKeyType;
    const algMatchesKey =
        ((signatureAlgorithm === 'rsa-pkcs1v15' || signatureAlgorithm === 'rsa-pss') &&
            (pubKeyType === 'rsa' || pubKeyType === 'rsa-pss')) ||
        (signatureAlgorithm === 'ecdsa' && pubKeyType === 'ec') ||
        (signatureAlgorithm === 'ed25519' && pubKeyType === 'ed25519') ||
        (signatureAlgorithm === 'ed448' && pubKeyType === 'ed448');
    if (!algMatchesKey) {
        throw new PadesError(
            `Requested signatureAlgorithm "${signatureAlgorithm}" is incompatible with certificate key type "${String(pubKeyType)}"`,
            { code: 'CONFIGURATION_ERROR' },
        );
    }
    if (signatureAlgorithm === 'ed25519' && hashAlgorithm !== 'sha512') {
        throw new PadesError(
            `Ed25519 requires hashAlgorithm="sha512" per RFC 8419 §3.1 (got "${hashAlgorithm}")`,
            { code: 'UNSUPPORTED_ALGORITHM' },
        );
    }
    if (signatureAlgorithm === 'ed448' && hashAlgorithm !== 'shake256') {
        throw new PadesError(
            `Ed448 requires hashAlgorithm="shake256" per RFC 8419 §3.2 (got "${hashAlgorithm}")`,
            { code: 'UNSUPPORTED_ALGORITHM' },
        );
    }
    // RFC 5754 §2: SHA-2 / SHA-3 / SHAKE digest AlgorithmIdentifiers in CMS MUST omit parameters (absent, not NULL)
    const digestAlgId = encodeAlgorithmIdentifier(hashNameToOid(hashAlgorithm), null);
    // RFC 8017 §9.2 (EMSA-PKCS1-v1_5): DigestInfo MUST include explicit ASN.1 NULL parameter for PKCS#11 / HSM
    const digestInfoAlgId = encodeAlgorithmIdentifier(hashNameToOid(hashAlgorithm));
    const sigAlgEncoded = encodeSignatureAlgorithmIdentifier(
        signatureAlgorithm,
        hashAlgorithm,
        pssSaltLength,
    );

    const attrContentType = encodeAttribute(OID.CONTENT_TYPE, [encodeOid(OID.DATA)]);
    const attrMessageDigest = encodeAttribute(OID.MESSAGE_DIGEST, [encodeOctetString(documentDigest)]);
    const essCertIdV2 = buildEssCertIdV2(signerCert, hashAlgorithm);
    const signingCertificateV2 = encodeSequence([encodeSequence([essCertIdV2])]);
    const attrSigningCertV2 = encodeAttribute(OID.SIGNING_CERTIFICATE_V2, [signingCertificateV2]);

    const signedAttrsList = [attrContentType, attrMessageDigest, attrSigningCertV2];
    if (options.signaturePolicy) {
        signedAttrsList.push(encodeSignaturePolicyAttribute(options.signaturePolicy));
    }
    if (options.commitmentType) {
        signedAttrsList.push(encodeCommitmentTypeAttribute(options.commitmentType));
    }
    if (options.signerAttributes) {
        const signerAttrsEncoded = encodeSignerAttributesV2(options.signerAttributes);
        if (signerAttrsEncoded) signedAttrsList.push(signerAttrsEncoded);
    }
    if (options.contentTimestampTokenDer) {
        signedAttrsList.push(encodeAttribute(OID.CONTENT_TIMESTAMP, [options.contentTimestampTokenDer]));
    }
    const signedAttrsSetDer = encodeSet(signedAttrsList, true);
    const sortedAttrsContent = Buffer.concat(
        [...signedAttrsList].sort((a, b) => Buffer.compare(a, b)),
    );
    const signedAttrsImplicit0 = encodeContext(0, sortedAttrsContent, true);
    const digest = computeCmsDigest(hashAlgorithm, signedAttrsSetDer);
    const digestInfoDer = encodeSequence([digestInfoAlgId, encodeOctetString(digest)]);

    return {
        signerCert,
        hashAlgorithm,
        signatureAlgorithm,
        signatureAlgorithmOid: sigAlgEncoded.oid,
        signatureAlgorithmParamsDer: sigAlgEncoded.paramsDer,
        pssSaltLength,
        digestAlgId,
        sigAlgId: sigAlgEncoded.der,
        signedAttrsSetDer,
        signedAttrsImplicit0,
        digest,
        digestInfoDer,
    };
}

/**
 * Step 2 of two-phase CMS construction: assembles the detached CMS SignedData from the
 * remotely produced signature value, normalizes ECDSA P1363 -> DER if needed, optionally
 * attaches an RFC 3161 signature timestamp (B-T), and self-verifies the resulting CMS.
 */
export async function assemblePadesCms(options: AssemblePadesCmsOptions): Promise<BuildPadesCmsResult> {
    const {
        signerCert,
        hashAlgorithm,
        signatureAlgorithm,
        pssSaltLength,
        signedAttrsImplicit0,
        certificateChain,
        getSignatureTimestamp,
    } = options;

    if (!Buffer.isBuffer(options.signatureValue) || options.signatureValue.length === 0) {
        throw new PadesError('Signer returned an empty or invalid signature buffer', {
            code: 'SIGNER_ERROR',
        });
    }

    const signatureValue =
        signatureAlgorithm === 'ecdsa'
            ? normalizeEcdsaSignatureToDer(
                  options.signatureValue,
                  signerCert.x509.publicKey.asymmetricKeyDetails?.namedCurve,
              )
            : options.signatureValue;

    const chainCerts = (certificateChain ?? []).map((c) => parseCertificate(c));
    const seen = new Set<string>([signerCert.fingerprint256]);
    const embeddedCertsDer: Buffer[] = [signerCert.rawDer];
    for (const c of chainCerts) {
        if (!seen.has(c.fingerprint256)) {
            seen.add(c.fingerprint256);
            embeddedCertsDer.push(c.rawDer);
        }
    }

    const digestAlgId = encodeAlgorithmIdentifier(hashNameToOid(hashAlgorithm), null);
    const sigAlgId = encodeSignatureAlgorithmIdentifier(
        signatureAlgorithm,
        hashAlgorithm,
        pssSaltLength,
    ).der;

    const useSki = options.signerIdentifier === 'subjectKeyIdentifier';
    let signerInfoVersion = 1;
    let sidEncoded: Buffer;
    if (useSki) {
        if (!signerCert.subjectKeyIdentifier) {
            throw new PadesError(
                'signerIdentifier="subjectKeyIdentifier" requires the signer certificate to contain a SubjectKeyIdentifier (2.5.29.14) extension',
                { code: 'CONFIGURATION_ERROR' },
            );
        }
        signerInfoVersion = 3;
        sidEncoded = encodeContext(0, signerCert.subjectKeyIdentifier, false);
    } else {
        sidEncoded = encodeSequence([signerCert.issuerDer, signerCert.serialNumberDer]);
    }

    const signedDataVersion = signerInfoVersion === 3 ? 3 : 1;
    const encapContentInfo = encodeSequence([encodeOid(OID.DATA)]);
    // X.690 §11.6: CertificateSet is [0] IMPLICIT SET OF CertificateChoices — sort DER lexicographically
    const sortedCertsDer = [...embeddedCertsDer].sort((a, b) => Buffer.compare(a, b));
    const certificatesImplicit0 = encodeContext(0, Buffer.concat(sortedCertsDer), true);

    const buildCmsDer = (unsignedAttrs?: Buffer): Buffer => {
        const signerInfoFields: Buffer[] = [
            encodeInteger(signerInfoVersion),
            sidEncoded,
            digestAlgId,
            signedAttrsImplicit0,
            sigAlgId,
            encodeOctetString(signatureValue),
        ];
        if (unsignedAttrs) {
            signerInfoFields.push(unsignedAttrs);
        }
        const signerInfo = encodeSequence(signerInfoFields);
        const signedData = encodeSequence([
            encodeInteger(signedDataVersion),
            encodeSet([digestAlgId]),
            encapContentInfo,
            certificatesImplicit0,
            encodeSet([signerInfo]),
        ]);
        return encodeSequence([encodeOid(OID.SIGNED_DATA), encodeContext(0, signedData, true)]);
    };

    // Self-verify signature BEFORE calling TSA so a wrong-key signature never wastes a billable TSA request (N6)
    const preTsaCmsDer = buildCmsDer();
    if (!verifyCmsCrypto(parseCmsSignedData(preTsaCmsDer))) {
        throw new PadesError(
            'Signer produced a signature that failed cryptographic verification against its certificate ' +
                '(check signing key, hash algorithm, or RSA-PSS/ECDSA encoding)',
            { code: 'SIGNER_ERROR' },
        );
    }

    // Pre-validate & encode signaturePolicyStore BEFORE calling TSA so invalid config never wastes a TSA request
    const policyStoreAttr = options.signaturePolicyStore
        ? encodeSignaturePolicyStoreAttribute(options.signaturePolicyStore)
        : undefined;

    // Optional unsigned attributes: id-aa-signatureTimeStampToken (B-T) and id-aa-ets-sigPolicyStore
    const unsignedAttrsList: Buffer[] = [];
    if (getSignatureTimestamp) {
        const tstTokenDer = await getSignatureTimestamp(signatureValue);
        unsignedAttrsList.push(encodeAttribute(OID.SIGNATURE_TIMESTAMP_TOKEN, [tstTokenDer]));
    }
    if (policyStoreAttr) {
        unsignedAttrsList.push(policyStoreAttr);
    }

    let cmsDer = preTsaCmsDer;
    if (unsignedAttrsList.length > 0) {
        const sortedUnsigned = [...unsignedAttrsList].sort((a, b) => Buffer.compare(a, b));
        const unsignedAttrsImplicit1 = encodeContext(1, Buffer.concat(sortedUnsigned), true);
        cmsDer = buildCmsDer(unsignedAttrsImplicit1);
    }

    return {
        cmsDer,
        signatureValue,
        signerCert,
        embeddedCertsDer,
    };
}

/**
 * Builds a PAdES-compliant detached CMS SignedData (ETSI EN 319 142-1 / CAdES-B / CAdES-T).
 * Per ETSI EN 319 142-1 §6.3, the CMS signing-time attribute is intentionally omitted.
 */
export async function buildPadesCms(options: BuildPadesCmsOptions): Promise<BuildPadesCmsResult> {
    const { documentDigest, hashAlgorithm, signer, getSignatureTimestamp } = options;
    const signerCert = options.signerCert ?? parseCertificate(await signer.getCertificate());

    const prepared = preparePadesSignedAttrs({
        documentDigest,
        hashAlgorithm,
        signerCert,
        signatureAlgorithm: signer.signatureAlgorithm,
        pssSaltLength: signer.pssSaltLength,
    });

    const rawSignatureValue = await signer.sign({
        signedAttrsDer: prepared.signedAttrsSetDer,
        digest: prepared.digest,
        digestInfoDer: prepared.digestInfoDer,
        hashAlgorithm,
        signatureAlgorithm: prepared.signatureAlgorithm,
        signatureAlgorithmOid: prepared.signatureAlgorithmOid,
        signatureAlgorithmParamsDer: prepared.signatureAlgorithmParamsDer,
    });

    // Fetch certificate chain AFTER signing (supports QTSPs that only return the chain post-authorization)
    const certificateChain = signer.getCertificateChain ? await signer.getCertificateChain() : [];

    return assemblePadesCms({
        signerCert,
        hashAlgorithm,
        signatureAlgorithm: prepared.signatureAlgorithm,
        pssSaltLength: prepared.pssSaltLength,
        signedAttrsImplicit0: prepared.signedAttrsImplicit0,
        signatureValue: rawSignatureValue,
        certificateChain,
        signerIdentifier: options.signerIdentifier,
        getSignatureTimestamp,
    });
}
