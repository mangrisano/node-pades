import type { CmsHashAlgorithmName, HashAlgorithmName } from '../asn1/oids.js';
import type { ParsedQcStatements } from '../asn1/x509.js';
import type { ParsedTrustedList } from '../eidas/tsl.js';

export type { CmsHashAlgorithmName, HashAlgorithmName, ParsedQcStatements, ParsedTrustedList };

/** PAdES conformance levels according to ETSI EN 319 142-1 */
export type PadesLevel = 'B-B' | 'B-T' | 'B-LT' | 'B-LTA';

/** Supported PDF signature SubFilter values (ETSI EN 319 142-1 & EN 319 142-2) */
export type PdfSignatureSubFilter = 'ETSI.CAdES.detached' | 'adbe.pkcs7.detached';

export type SignatureAlgorithm = 'rsa-pkcs1v15' | 'rsa-pss' | 'ecdsa' | 'ed25519' | 'ed448';

/** ETSI EN 319 102-1 §5.1.3 normative 3-valued validation status */
export type EtsiValidationStatus = 'TOTAL_PASSED' | 'TOTAL_FAILED' | 'INDETERMINATE';

/** ETSI EN 319 102-1 §5.1.3 normative sub-indications */
export type EtsiSubIndication =
    | 'FORMAT_FAILURE'
    | 'HASH_FAILURE'
    | 'SIG_CRYPTO_FAILURE'
    | 'REVOKED'
    | 'REVOKED_NO_POE'
    | 'REVOKED_CA_NO_POE'
    | 'NOT_YET_VALID'
    | 'TIMESTAMP_ORDER_FAILURE'
    | 'REVOCATION_OUT_OF_BOUNDS_NO_POE'
    | 'OUT_OF_BOUNDS_NO_POE'
    | 'OUT_OF_BOUNDS_NOT_REVOKED'
    | 'CRYPTO_CONSTRAINTS_FAILURE'
    | 'NO_CERTIFICATE_CHAIN_FOUND'
    | 'CERTIFICATE_CHAIN_GENERAL_FAILURE'
    | 'TRY_LATER'
    | 'NO_POE'
    | 'GENERIC';

/** eIDAS certificate qualification classification derived from ETSI EN 319 412-5 QCStatements */
export type EidasQualificationLevel = 'QES' | 'QSeal' | 'AdES-QC' | 'AdES';

/** ETSI EN 319 142-1 / RFC 5126 signature-policy-identifier (PAdES-EPES) */
export interface SignaturePolicyOptions {
    /** Signature policy OID (e.g. '2.16.380.1.1.1') */
    oid: string;
    /** Hash algorithm used to compute `hashValue` (default: 'sha256') */
    hashAlgorithm?: HashAlgorithmName;
    /** Digest bytes of the signature policy document */
    hashValue: Buffer;
    /** Optional policy URI qualifier (`id-spq-ets-uri`) */
    qualifierUri?: string;
    /** Optional policy user notice explicit text (`id-spq-ets-unotice`) */
    userNotice?: string;
}

/** ETSI EN 319 122-1 §5.2.9 signature-policy-store unsigned attribute */
export interface SignaturePolicyStoreOptions {
    /** Technical specification OID of the policy document format (SPDocSpecification.oid) */
    oid?: string;
    /** Technical specification URI of the policy document format (SPDocSpecification.uri, IA5String) */
    uri?: string;
    /** Raw bytes of the signature policy document to embed inside the unsigned attribute */
    document: Buffer;
}

/** ETSI EN 319 122-1 §5.2.6.1 signer-attributes-v2 (claimed roles, certified attributes, signed assertions) */
export interface SignerAttributesOptions {
    /** Claimed signer roles (e.g. ['CEO', 'Legal Representative']) encoded under claimedAttributes [0] */
    claimedRoles?: string[];
    /** DER-encoded CertifiedAttributeChoice elements (e.g. X.509 AttributeCertificate [0] IMPLICIT) for certifiedAttributesV2 [1] */
    certifiedAttributesDer?: Buffer[];
    /** DER-encoded SignedAssertion elements for signedAssertions [2] */
    signedAssertionsDer?: Buffer[];
}

/** ETSI EN 319 122-1 / RFC 5126 commitment-type-indication presets or custom OID */
export type CommitmentType =
    | 'proofOfOrigin'
    | 'proofOfReceipt'
    | 'proofOfDelivery'
    | 'proofOfSender'
    | 'proofOfApproval'
    | 'proofOfCreation'
    | (string & {});

export interface SignInput {
    /** DER-encoded CMS SignedAttributes SET (tag 0x31) to be signed */
    signedAttrsDer: Buffer;
    /** Pre-computed digest of signedAttrsDer using hashAlgorithm */
    digest: Buffer;
    /** DER-encoded DigestInfo (SEQUENCE { digestAlgorithm, digest }) for raw PKCS#11 CKM_RSA_PKCS / CSC rsaEncryption */
    digestInfoDer: Buffer;
    /** Hash algorithm used */
    hashAlgorithm: CmsHashAlgorithmName;
    /** Signature algorithm used */
    signatureAlgorithm: SignatureAlgorithm;
    /** CMS signatureAlgorithm OID (e.g. for CSC v2 `signAlgo`) */
    signatureAlgorithmOid: string;
    /** Optional DER-encoded AlgorithmIdentifier parameters (e.g. RSASSA-PSS-params for CSC v2 `signAlgoParams`) */
    signatureAlgorithmParamsDer?: Buffer;
}

/**
 * Asynchronous custom signer interface (for HSM, KMS, PKCS#11, or remote signing APIs).
 */
export interface Signer {
    /** Returns the signer's X.509 certificate (DER Buffer or PEM string). */
    getCertificate(): Promise<Buffer | string> | Buffer | string;
    /** Optional intermediate/root CA certificates to embed in CMS and DSS. */
    getCertificateChain?(): Promise<Array<Buffer | string>> | Array<Buffer | string>;
    /**
     * Signature algorithm. If omitted, inferred from the signer certificate's public key
     * ('rsa-pkcs1v15' for RSA, 'rsa-pss' for RSA-PSS, 'ecdsa' for EC).
     */
    signatureAlgorithm?: SignatureAlgorithm;
    /**
     * Optional RSA-PSS salt length in bytes when `signatureAlgorithm === 'rsa-pss'`.
     * Defaults to the hash output length (32 for SHA-256, 48 for SHA-384, 64 for SHA-512).
     */
    pssSaltLength?: number;
    /**
     * Produces the cryptographic signature over `input.signedAttrsDer` (or `input.digest` / `input.digestInfoDer`).
     * - RSA PKCS#1 v1.5 / RSA-PSS: raw signature octets
     * - ECDSA: DER-encoded SEQUENCE { r INTEGER, s INTEGER } or raw IEEE P1363 (r || s)
     */
    sign(input: SignInput): Promise<Buffer>;
}

/**
 * RFC 3161 Time-Stamping Authority client interface.
 * Implement this to customize HTTP transport, auth headers, or mock TSAs in tests.
 */
export interface TsaClient {
    /**
     * Requests an RFC 3161 TimeStampToken (DER-encoded CMS ContentInfo) for the given hash.
     */
    getTimestampToken(digest: Buffer, hashAlgorithm: HashAlgorithmName): Promise<Buffer>;
}

export interface HttpTsaOptions {
    /** TSA HTTP(S) endpoint URL */
    url: string;
    /** Optional Basic Auth credentials */
    username?: string;
    password?: string;
    /** Optional extra HTTP headers */
    headers?: Record<string, string>;
    /** Request timeout in milliseconds (default: 15000) */
    timeoutMs?: number;
    /** Maximum allowed TSA response size in bytes (default: 1048576 = 1 MiB) */
    maxResponseBytes?: number;
    /** Optional custom fetch implementation (for corporate proxies, mTLS, or testing) */
    fetchFn?: typeof fetch;
    /** Optional TSA policy OID */
    policyOid?: string;
}

export interface ValidationDataBundle {
    /** DER-encoded X.509 certificates */
    certs: Buffer[];
    /** DER-encoded OCSP responses (OCSPResponse) */
    ocsps: Buffer[];
    /** DER-encoded Certificate Revocation Lists (CertificateList) */
    crls: Buffer[];
}

/**
 * Pluggable revocation/LTV data provider for PAdES B-LT and B-LTA.
 */
export interface RevocationProvider {
    collectValidationData(certificatesDer: Buffer[]): Promise<ValidationDataBundle>;
}

export interface VisibleSignatureImage {
    /** Raw JPEG or PNG bytes */
    data: Buffer;
    /** Image format */
    format: 'jpeg' | 'png';
}

export interface VisibleSignatureOptions {
    /** 0-based page index where the signature widget will be placed (default: 0) */
    pageIndex?: number;
    /**
     * Bounding rectangle `[x, y, width, height]` of the signature box.
     * Interpreted according to `origin` (default `'bottom-left'`) and `units` (default `'points'`).
     */
    rect: [number, number, number, number];
    /**
     * Coordinate origin for `rect`:
     * - 'bottom-left': standard PDF coordinates (default)
     * - 'top-left': browser/frontend coordinates (converted automatically using the page height)
     */
    origin?: 'bottom-left' | 'top-left';
    /**
     * Units for `rect`:
     * - 'points': PDF user-space points (1 pt = 1/72 inch, default)
     * - 'percent': normalized ratios in `0..1` relative to the target page width and height
     */
    units?: 'points' | 'percent';
    /**
     * Custom lines of text rendered inside the signature box.
     * - Omit (`undefined`) to use default signer/date/reason text.
     * - Pass an empty array (`[]`) to render no text (e.g. image-only signature from a frontend canvas).
     */
    textLines?: string[];
    /** Optional image (JPEG or PNG, e.g. logo, handwritten signature, or pre-rendered stamp) */
    image?: VisibleSignatureImage;
    /**
     * How `image` is placed inside the signature box:
     * - 'left': icon/logo on the left side when text is present, full box when no text (default)
     * - 'fill': stretches image to fill the entire box
     * - 'background': draws image full-box behind the text lines
     */
    imageFit?: 'left' | 'fill' | 'background';
    /** Font size in points (default: 9) */
    fontSize?: number;
    /**
     * Optional TrueType (.ttf) font bytes to embed inside the PDF (/FontFile2).
     * Required when rendering text in strict PDF/A mode (`pdfA: true`), since PDF/A forbids
     * unembedded standard fonts like Helvetica.
     */
    fontData?: Buffer;
    /** Optional RGB text color [r, g, b] in 0..1 (default: [0.1, 0.1, 0.1]) */
    textColor?: [number, number, number];
    /** Whether to draw a thin border around the signature box (default: true) */
    border?: boolean;
    /** Optional RGB border color [r, g, b] in 0..1 (default: [0.4, 0.4, 0.4]) */
    borderColor?: [number, number, number];
    /** Optional RGB background fill color [r, g, b] in 0..1 */
    backgroundColor?: [number, number, number];
    /**
     * When true, flattens PNG alpha transparency onto `backgroundColor` (or white) so no
     * `/SMask` transparency object is emitted (required for PDF/A-1b). Automatically enabled
     * when `SignPdfOptions.pdfA` is true.
     */
    flattenAlpha?: boolean;
}

/** ISO 32000-1 §12.8.2.3 /FieldMDP and §12.7.4.5 /Lock field-locking policy */
export interface FieldMdpOptions {
    /** Which fields are locked by this signature */
    action: 'All' | 'Include' | 'Exclude';
    /** Fully-qualified field names (required when action is 'Include' or 'Exclude') */
    fields?: string[];
}

export interface SignPdfOptions {
    /** Custom asynchronous signer */
    signer: Signer;
    /** Target PAdES level (default: 'B-B') */
    level?: PadesLevel;
    /** Digest algorithm (default: 'sha256', or 'sha512' for Ed25519, 'shake256' for Ed448) */
    hashAlgorithm?: HashAlgorithmName;
    /** PDF signature SubFilter (default: 'ETSI.CAdES.detached'; use 'adbe.pkcs7.detached' for EN 319 142-2 basic profile) */
    subFilter?: PdfSignatureSubFilter;
    /** PDF signature field name (auto-generated unique name if omitted) */
    fieldName?: string;
    /** Reason for signing (/Reason in signature dictionary) */
    reason?: string;
    /** Location of signing (/Location in signature dictionary) */
    location?: string;
    /** Signer contact info (/ContactInfo in signature dictionary) */
    contactInfo?: string;
    /** Signer name (/Name in signature dictionary) */
    name?: string;
    /** Signing date for PDF /M entry (default: current date) */
    signingDate?: Date;
    /** Visible signature appearance options (if omitted, signature is invisible) */
    visible?: VisibleSignatureOptions;
    /**
     * TSA client or HTTP TSA configuration.
     * Required when level is 'B-T', 'B-LT', or 'B-LTA'.
     */
    tsa?: TsaClient | HttpTsaOptions;
    /**
     * Revocation provider for collecting OCSP/CRL data for B-LT / B-LTA.
     * If omitted for B-LT/B-LTA, the built-in HTTP OCSP/CRL collector is used.
     */
    revocationProvider?: RevocationProvider;
    /**
     * Optional pre-collected validation data to embed in /DSS (merged with revocationProvider output).
     */
    extraValidationData?: Partial<ValidationDataBundle>;
    /**
     * Reserved byte size for the hex-encoded CMS /Contents placeholder (default: 16384 bytes = 32768 hex chars).
     */
    signatureLength?: number;
    /**
     * Reserved byte size for the B-LTA Document Time-Stamp /Contents placeholder (default: 12288 bytes).
     */
    docTimestampLength?: number;
    /**
     * Optional ISO 32000-1 /DocMDP certification signature permission level:
     * - 1: No changes to the document are permitted
     * - 2: Permitted changes are filling in forms, instantiating page templates, and signing
     * - 3: Same as 2, plus annotation creation, deletion, and modification
     */
    docMdpPermission?: 1 | 2 | 3;
    /** Optional ISO 32000-1 /FieldMDP + /Lock field-locking policy */
    fieldMdp?: FieldMdpOptions;
    /** Optional ETSI EN 319 142-1 signature-policy-identifier attribute (PAdES-EPES) */
    signaturePolicy?: SignaturePolicyOptions;
    /**
     * Optional ETSI EN 319 142-1 commitment-type-indication attribute.
     * Per ETSI EN 319 142-1 Table 1, when present the PDF `/Reason` entry is automatically omitted.
     */
    commitmentType?: CommitmentType;
    /** Optional ETSI EN 319 122-1 signer-attributes-v2 (claimed roles) */
    signerAttributes?: SignerAttributesOptions;
    /** Optional ETSI EN 319 122-1 signature-policy-store unsigned attribute */
    signaturePolicyStore?: SignaturePolicyStoreOptions;
    /**
     * When true, requests an RFC 3161 content-time-stamp (`id-aa-ets-contentTimestamp`) over the
     * prepared PDF ByteRange bytes using `options.tsa` before calling `signer.sign()`.
     */
    includeContentTimestamp?: boolean;
    /** Optional pre-computed RFC 3161 content-time-stamp token DER over the PDF ByteRange bytes */
    contentTimestampTokenDer?: Buffer;
    /**
     * CMS SignerIdentifier format (RFC 5652 §5.3).
     * Defaults to 'issuerAndSerialNumber' (SignerInfo v1).
     * 'subjectKeyIdentifier' uses SignerInfo v3 (requires SKI extension on signer certificate).
     */
    signerIdentifier?: 'issuerAndSerialNumber' | 'subjectKeyIdentifier';
    /**
     * Enables strict PDF/A-safe signing mode (ISO 19005-1/2/3):
     * - Forbids unembedded standard fonts (requires `visible.fontData` TTF or `visible.textLines: []`)
     * - Automatically flattens PNG alpha transparency (no `/SMask`, safe for PDF/A-1b/2b/3b)
     * - Ensures all signature widgets have valid `/AP /N` appearance streams
     */
    pdfA?: boolean;
    /**
     * When true (default for B-LT / B-LTA), throws `PadesError` (`LTV_INCOMPLETE`) if
     * any non-root certificate in the signer or signature-timestamp TSA chain lacks verified
     * OCSP or CRL revocation data in `/DSS`.
     */
    strictLtv?: boolean;
    /**
     * When true, throws `PadesError` (`SIGNER_REVOKED`, carrying `partialPdf`) if collected
     * B-LT/B-LTA revocation data proves the signer or TSA certificate is already revoked.
     */
    rejectRevoked?: boolean;
}

export interface AddLtvOptions {
    /** Custom revocation provider (defaults to built-in HTTP OCSP/CRL collector) */
    revocationProvider?: RevocationProvider;
    /** Extra certs / OCSP / CRL data to include in /DSS */
    extraValidationData?: Partial<ValidationDataBundle>;
    /**
     * When true, throws `PadesError` (`LTV_INCOMPLETE`) if any non-root certificate in the
     * signature or TSA chain lacks verified OCSP or CRL revocation data.
     */
    strictLtv?: boolean;
    /**
     * When true, throws `PadesError` (`SIGNER_REVOKED`) if collected revocation data shows
     * any signer or TSA certificate is revoked.
     */
    rejectRevoked?: boolean;
}

export interface ExtendLtaOptions {
    /** TSA client or HTTP TSA configuration for the new archive DocTimeStamp */
    tsa: TsaClient | HttpTsaOptions;
    /** Revocation provider for collecting fresh OCSP/CRL data for all existing signatures & DocTimeStamps */
    revocationProvider?: RevocationProvider;
    /** Extra pre-collected validation data to merge into /DSS */
    extraValidationData?: Partial<ValidationDataBundle>;
    /** Hash algorithm for the new archive DocTimeStamp (default: 'sha256') */
    hashAlgorithm?: HashAlgorithmName;
    /** Reserved byte size for the new DocTimeStamp placeholder (default: 12288) */
    signatureLength?: number;
    /** Enforce per-certificate LTV completeness before appending the archive DocTimeStamp (default: true) */
    strictLtv?: boolean;
}

export interface AddDocTimestampOptions {
    /** TSA client or HTTP TSA configuration */
    tsa: TsaClient | HttpTsaOptions;
    /** Hash algorithm for the Document Time-Stamp (default: 'sha256') */
    hashAlgorithm?: HashAlgorithmName;
    /** Field name for the DocTimeStamp signature field */
    fieldName?: string;
    /** Reserved byte size for the timestamp token (default: 12288) */
    signatureLength?: number;
}

/**
 * JSON-serializable state produced by `prepareSignature()` and consumed by `finalizeSignature()`.
 * Safe to store in Redis, SQL, or pass across microservices during remote OTP / CSC v2 approval flows.
 */
export interface PreparedSignatureState {
    readonly version: 1;
    /** SHA-256 hex digest of `preparedPdf` for integrity binding across storage round-trips */
    readonly preparedPdfSha256: string;
    readonly byteRange: [number, number, number, number];
    readonly contentsHexStart: number;
    readonly contentsHexLength: number;
    readonly signatureLength: number;
    readonly hashAlgorithm: CmsHashAlgorithmName;
    readonly signatureAlgorithm: SignatureAlgorithm;
    readonly signerIdentifier: 'issuerAndSerialNumber' | 'subjectKeyIdentifier';
    readonly pssSaltLength?: number;
    /** Optional serialized signaturePolicy (EPES) for deterministic re-binding in finalizeSignature */
    readonly signaturePolicy?: {
        oid: string;
        hashAlgorithm: HashAlgorithmName;
        hashValueBase64: string;
        qualifierUri?: string;
        userNotice?: string;
    };
    /** Optional commitmentType for deterministic re-binding in finalizeSignature */
    readonly commitmentType?: CommitmentType;
    /** Optional signerAttributes (claimedRoles / certifiedAttributes / signedAssertions) for deterministic re-binding */
    readonly signerAttributes?: {
        claimedRoles?: string[];
        certifiedAttributesDerBase64?: string[];
        signedAssertionsDerBase64?: string[];
    };
    /** Optional base64-encoded content-time-stamp token DER for deterministic re-binding */
    readonly contentTimestampTokenDerBase64?: string;
    /** Base64-encoded signer leaf certificate DER */
    readonly signerCertDerBase64: string;
    /** Base64-encoded DER of CMS SignedAttributes SET (tag 0x31) */
    readonly signedAttrsSetDerBase64: string;
    /** Base64-encoded DER of CMS SignedAttributes [0] IMPLICIT */
    readonly signedAttrsImplicit0Base64: string;
    /** Base64-encoded document digest over ByteRange */
    readonly documentDigestBase64: string;
}

export interface PrepareSignatureOptions {
    /** Signer's X.509 leaf certificate (DER Buffer or PEM string) */
    certificate: Buffer | string;
    /** Digest algorithm (default: 'sha256', or 'sha512' for Ed25519, 'shake256' for Ed448) */
    hashAlgorithm?: HashAlgorithmName;
    /** PDF signature SubFilter (default: 'ETSI.CAdES.detached') */
    subFilter?: PdfSignatureSubFilter;
    /** Signature algorithm (inferred from certificate public key if omitted) */
    signatureAlgorithm?: SignatureAlgorithm;
    /** Optional RSA-PSS salt length in bytes (defaults to hash byte length) */
    pssSaltLength?: number;
    /** CMS SignerIdentifier format (default: 'issuerAndSerialNumber') */
    signerIdentifier?: 'issuerAndSerialNumber' | 'subjectKeyIdentifier';
    /** PDF signature field name (auto-generated unique name if omitted) */
    fieldName?: string;
    reason?: string;
    location?: string;
    contactInfo?: string;
    name?: string;
    signingDate?: Date;
    visible?: VisibleSignatureOptions;
    /** Optional ISO 32000-1 /DocMDP certification permission level (1, 2, or 3) */
    docMdpPermission?: 1 | 2 | 3;
    /** Optional ISO 32000-1 /FieldMDP + /Lock field-locking policy */
    fieldMdp?: FieldMdpOptions;
    /** Optional ETSI EN 319 142-1 signature-policy-identifier attribute (PAdES-EPES) */
    signaturePolicy?: SignaturePolicyOptions;
    /** Optional ETSI EN 319 142-1 commitment-type-indication attribute (suppresses `/Reason` per Table 1) */
    commitmentType?: CommitmentType;
    /** Optional ETSI EN 319 122-1 signer-attributes-v2 (claimed roles) */
    signerAttributes?: SignerAttributesOptions;
    /** Optional pre-computed RFC 3161 content-time-stamp token DER (id-aa-ets-contentTimestamp) */
    contentTimestampTokenDer?: Buffer;
    /** Enables strict PDF/A-safe signing mode (auto-detected from XMP if omitted) */
    pdfA?: boolean;
    /** Reserved byte size for the CMS /Contents placeholder (default: 16384) */
    signatureLength?: number;
    /** Set true when planning to finalize at B-T/B-LT/B-LTA so placeholder size pre-check accounts for the TSA token */
    reserveTsaSpace?: boolean;
}

export interface PrepareSignatureResult {
    /** PDF with incremental update, patched /ByteRange, and zero-filled /Contents placeholder (store until finalize) */
    preparedPdf: Buffer;
    /** Compact, JSON-serializable state to pass to `finalizeSignature()` */
    state: PreparedSignatureState;
    /** Exact signing inputs (digest, DigestInfo DER, SignedAttributes DER, algorithm OID/params) for remote CSC/HSM */
    toBeSigned: SignInput;
}

export interface FinalizeSignatureOptions {
    /** Raw signature bytes returned by the remote signer / HSM / CSC `signatures/signHash` */
    signatureValue: Buffer;
    /** Optional intermediate/root CA certificates to embed in CMS (may arrive in Phase 2) */
    certificateChain?: Array<Buffer | string>;
    /** Target PAdES level (default: 'B-B') */
    level?: PadesLevel;
    /** TSA client or HTTP TSA configuration (required for B-T, B-LT, B-LTA) */
    tsa?: TsaClient | HttpTsaOptions;
    /** Revocation provider for B-LT / B-LTA */
    revocationProvider?: RevocationProvider;
    /** Extra pre-collected validation data to embed in /DSS */
    extraValidationData?: Partial<ValidationDataBundle>;
    /** Fail with PadesError('LTV_INCOMPLETE') if any non-root signer/TSA cert lacks OCSP/CRL data (default: true) */
    strictLtv?: boolean;
    /** Fail with PadesError('SIGNER_REVOKED') if collected revocation data proves signer/TSA cert is revoked */
    rejectRevoked?: boolean;
    /** Optional ETSI EN 319 122-1 signature-policy-store unsigned attribute */
    signaturePolicyStore?: SignaturePolicyStoreOptions;
    /** Reserved byte size for the B-LTA DocTimeStamp placeholder (default: 12288) */
    docTimestampLength?: number;
}

export interface VerifyPdfOptions {
    /**
     * List of trusted root/CA certificates (DER Buffer or PEM string).
     * Required for `valid: true` unless `allowUntrusted: true` or `trustedLists` is provided.
     */
    trustedCertificates?: Array<Buffer | string>;
    /**
     * Optional ETSI TS 119 612 EU/National Trusted Lists (raw XML Buffer/string or pre-parsed `ParsedTrustedList`).
     * Active granted `CA/QC` certificates are added as signer trust anchors and `TSA/QTST` as timestamp trust anchors,
     * evaluated at the signature validation date (`ServiceHistory` + `StatusStartingTime`).
     * Callers MUST verify the XMLDSig authenticity of raw TSL XML against the EU LOTL before trusting it.
     */
    trustedLists?: Array<Buffer | string | ParsedTrustedList>;
    /**
     * Reference date for certificate validity checks (default: trusted timestamp time if present, else now).
     * With strict revocation checks, a covering document timestamp before TSA expiry can establish
     * historical validity without moving this date for OCSP freshness checks.
     */
    validationDate?: Date;
    /**
     * When true, permits cryptographic-only verification without `trustedCertificates`
     * (still emits a warning that chain trust was not verified). Defaults to false (fail-closed).
     */
    allowUntrusted?: boolean;
    /**
     * When true, expired or not-yet-valid signer certificates produce warnings instead of failing validation.
     * Defaults to false (strict validity window enforcement).
     */
    allowExpiredCertificates?: boolean;
    /**
     * When true, allows legacy SHA-1 digests and RSA keys < 2048 bits during verification.
     * Defaults to false (rejects SHA-1 and weak keys).
     */
    allowWeakAlgorithms?: boolean;
    /**
     * When true, check OCSP/CRL coverage for non-root certificates in the signer, content timestamp,
     * signature timestamp and document timestamp chains. Missing evidence normally yields
     * `INDETERMINATE` / `TRY_LATER`. The coverage check exempts certificates carrying
     * `id-pkix-ocsp-nocheck` from the presence requirement, not from checks on available evidence.
     */
    requireRevocationData?: boolean;
}

export interface TimestampVerificationDetail {
    valid: boolean;
    /** SHA-256 digest of the DER timestamp token, in base64. */
    tokenDigest?: string;
    genTime?: Date;
    hashAlgorithm?: string;
    tsaSubject?: string;
    error?: string;
}

export interface SignatureVerificationDetail {
    fieldName: string;
    /** Base64 digests for ETSI TS 119 102-2, without retaining the document or CMS bytes. */
    reportEvidence?: {
        signature?: { algorithm: CmsHashAlgorithmName; value: string };
        document?: { algorithm: CmsHashAlgorithmName; value: string };
        messageDigest?: string;
        certificateRefs: { algorithmOid: string; value: string }[];
        revocations: { fingerprint256: string; time: Date }[];
        cryptoChecked?: boolean;
    };
    subFilter: string;
    isDocTimestamp: boolean;
    /** Overall validity of this signature (integrity + crypto + ESSCertIDv2 + timestamp if present) */
    valid: boolean;
    /** Normative ETSI EN 319 102-1 3-valued validation status */
    status: EtsiValidationStatus;
    /** Normative ETSI EN 319 102-1 sub-indication when status is not TOTAL_PASSED */
    subIndication?: EtsiSubIndication;
    /** Best-Signature-Time (POE) established by signature timestamp or subsequent DocTimeStamp */
    bestSignatureTime?: Date;
    /** ByteRange covered bytes match the CMS messageDigest */
    integrityValid: boolean;
    /** Cryptographic signature over SignedAttributes verified against signer certificate */
    cryptoValid: boolean;
    /** Whether ByteRange covers the entire revision up to its %%EOF (or up to next incremental update) */
    coversWholeDocument: boolean;
    /** Whether ESSCertIDv2 / ESSCertID matches the signer certificate */
    essCertIdValid: boolean;
    /** Signer certificate info */
    signerCertificate?: {
        subject: string;
        issuer: string;
        serialNumber: string;
        validFrom: Date;
        validTo: Date;
        fingerprint256: string;
        expiredAtValidationTime: boolean;
        notYetValidAtValidationTime: boolean;
        /** Parsed eIDAS QCStatements (ETSI EN 319 412-5), if present */
        qcStatements?: ParsedQcStatements;
        /** eIDAS qualification classification inferred from QCStatements */
        eidasQualification?: EidasQualificationLevel;
    };
    /** Trust chain verification result (only evaluated if trustedCertificates provided) */
    chainTrusted?: boolean;
    /** Revocation status evaluated from embedded /DSS OCSP responses and CRLs */
    revocationStatus?: 'good' | 'revoked' | 'unknown';
    /** Source of the revocation status determination */
    revocationSource?: 'ocsp' | 'crl';
    /** DocMDP certification permission level (1, 2, or 3) if this is a certification signature */
    docMdpPermission?: 1 | 2 | 3;
    /** FieldMDP locking policy if this signature locks form fields */
    fieldMdp?: FieldMdpOptions;
    /** Signature policy OID (PAdES-EPES), if present in CMS SignedAttributes */
    signaturePolicyOid?: string;
    /** Commitment type OID, if present in CMS SignedAttributes */
    commitmentTypeOid?: string;
    /** Claimed signer roles from signer-attributes-v2, if present */
    claimedRoles?: string[];
    /** True if signer-attributes-v2 contains certifiedAttributesV2 [1] */
    hasCertifiedAttributes?: boolean;
    /** True if signer-attributes-v2 contains signedAssertions [2] */
    hasSignedAssertions?: boolean;
    /** True if CMS SignedAttributes contains id-aa-ets-contentTimestamp */
    hasContentTimestamp?: boolean;
    /** True if CMS UnsignedAttributes contains id-aa-ets-sigPolicyStore */
    hasSignaturePolicyStore?: boolean;
    /** Signature metadata from PDF dictionary */
    reason?: string;
    location?: string;
    contactInfo?: string;
    name?: string;
    signingDate?: string;
    /** Embedded RFC 3161 signature timestamp (for B-T+) or DocTimeStamp info */
    timestamp?: TimestampVerificationDetail;
    /** Embedded RFC 3161 content-time-stamp (id-aa-ets-contentTimestamp), if present */
    contentTimestamp?: TimestampVerificationDetail;
    /** Detected Baseline level for ETSI.CAdES.detached, absent for Adobe CMS and document timestamps. */
    detectedLevel?: PadesLevel;
    /** ByteRange array [offset1, len1, offset2, len2] */
    byteRange: [number, number, number, number];
    /** Errors or warnings found during verification */
    errors: string[];
    warnings: string[];
}

export interface VerificationResult {
    /** True if at least one signature exists and all signatures are valid */
    valid: boolean;
    /** Overall ETSI EN 319 102-1 3-valued validation status across all signatures */
    status: EtsiValidationStatus;
    /** All signatures and DocTimeStamps found in the PDF, in document order */
    signatures: SignatureVerificationDetail[];
    /** Whether the PDF contains a /DSS (Document Security Store) dictionary */
    hasDss: boolean;
    /** Counts of validation objects stored in /DSS */
    dssCounts: {
        certs: number;
        ocsps: number;
        crls: number;
        vriEntries: number;
    };
    /** Effective validation date/time used by verifyPdf() */
    validationTime: Date;
    /** Lowest common Baseline level across non-timestamp signatures, absent if any uses another format. */
    overallLevel?: PadesLevel;
}
