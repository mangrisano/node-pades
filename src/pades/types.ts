import type { HashAlgorithmName } from '../asn1/oids.js';

export type { HashAlgorithmName };

/** PAdES conformance levels according to ETSI EN 319 142-1 */
export type PadesLevel = 'B-B' | 'B-T' | 'B-LT' | 'B-LTA';

export type SignatureAlgorithm = 'rsa-pkcs1v15' | 'rsa-pss' | 'ecdsa';

export interface SignInput {
    /** DER-encoded CMS SignedAttributes SET (tag 0x31) to be signed */
    signedAttrsDer: Buffer;
    /** Pre-computed digest of signedAttrsDer using hashAlgorithm */
    digest: Buffer;
    /** Hash algorithm used */
    hashAlgorithm: HashAlgorithmName;
    /** Signature algorithm used */
    signatureAlgorithm: SignatureAlgorithm;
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
     * ('rsa-pkcs1v15' for RSA, 'ecdsa' for EC).
     */
    signatureAlgorithm?: SignatureAlgorithm;
    /**
     * Produces the cryptographic signature over `input.signedAttrsDer` (or `input.digest`).
     * - RSA PKCS#1 v1.5 / RSA-PSS: raw signature octets
     * - ECDSA: DER-encoded SEQUENCE { r INTEGER, s INTEGER }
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

export interface SignPdfOptions {
    /** Custom asynchronous signer */
    signer: Signer;
    /** Target PAdES level (default: 'B-B') */
    level?: PadesLevel;
    /** Digest algorithm (default: 'sha256') */
    hashAlgorithm?: HashAlgorithmName;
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
     * Optional ISO 32000-1 /DocMDP certification signature permission level:
     * - 1: No changes to the document are permitted
     * - 2: Permitted changes are filling in forms, instantiating page templates, and signing
     * - 3: Same as 2, plus annotation creation, deletion, and modification
     */
    docMdpPermission?: 1 | 2 | 3;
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
}

export interface AddLtvOptions {
    /** Custom revocation provider (defaults to built-in HTTP OCSP/CRL collector) */
    revocationProvider?: RevocationProvider;
    /** Extra certs / OCSP / CRL data to include in /DSS */
    extraValidationData?: Partial<ValidationDataBundle>;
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

export interface VerifyPdfOptions {
    /**
     * List of trusted root/CA certificates (DER Buffer or PEM string).
     * Required for `valid: true` unless `allowUntrusted: true` is explicitly set.
     */
    trustedCertificates?: Array<Buffer | string>;
    /** Reference date for certificate validity checks (default: trusted timestamp time if present, else now) */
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
}

export interface TimestampVerificationDetail {
    valid: boolean;
    genTime?: Date;
    hashAlgorithm?: string;
    tsaSubject?: string;
    error?: string;
}

export interface SignatureVerificationDetail {
    fieldName: string;
    subFilter: string;
    isDocTimestamp: boolean;
    /** Overall validity of this signature (integrity + crypto + ESSCertIDv2 + timestamp if present) */
    valid: boolean;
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
    };
    /** Trust chain verification result (only evaluated if trustedCertificates provided) */
    chainTrusted?: boolean;
    /** Revocation status evaluated from embedded /DSS OCSP responses and CRLs */
    revocationStatus?: 'good' | 'revoked' | 'unknown';
    /** Source of the revocation status determination */
    revocationSource?: 'ocsp' | 'crl';
    /** DocMDP certification permission level (1, 2, or 3) if this is a certification signature */
    docMdpPermission?: 1 | 2 | 3;
    /** Signature metadata from PDF dictionary */
    reason?: string;
    location?: string;
    contactInfo?: string;
    name?: string;
    signingDate?: string;
    /** Embedded RFC 3161 signature timestamp (for B-T+) or DocTimeStamp info */
    timestamp?: TimestampVerificationDetail;
    /** Detected PAdES conformance level for this signature */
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
    /** Highest PAdES level detected across the document */
    overallLevel?: PadesLevel;
}
