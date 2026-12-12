/**
 * Stable machine-readable error codes for enterprise observability and retry handling.
 */
export type PadesErrorCode =
    | 'INVALID_PDF'
    | 'ENCRYPTED_PDF_UNSUPPORTED'
    | 'DOCMDP_VIOLATION'
    | 'PDFA_VIOLATION'
    | 'PLACEHOLDER_OVERFLOW'
    | 'INVALID_ASN1'
    | 'INVALID_CMS'
    | 'INVALID_TIMESTAMP'
    | 'TSA_HTTP_ERROR'
    | 'REVOCATION_HTTP_ERROR'
    | 'LTV_INCOMPLETE'
    | 'SIGNER_REVOKED'
    | 'SSRF_BLOCKED'
    | 'RESPONSE_TOO_LARGE'
    | 'UNSUPPORTED_ALGORITHM'
    | 'SIGNER_ERROR'
    | 'CONFIGURATION_ERROR';

export interface PadesErrorOptions {
    code: PadesErrorCode;
    retryable?: boolean;
    cause?: unknown;
    /**
     * When a post-signing step (such as B-LT revocation collection or B-LTA DocTimeStamp) fails,
     * holds the already-signed PDF from the last completed level so remote/OTP signatures are not lost.
     */
    partialPdf?: Buffer;
}

/**
 * Base typed error class for all node-pades errors.
 */
export class PadesError extends Error {
    readonly code: PadesErrorCode;
    readonly retryable: boolean;
    readonly partialPdf?: Buffer;

    constructor(message: string, options: PadesErrorOptions) {
        super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
        this.name = 'PadesError';
        this.code = options.code;
        this.retryable = options.retryable ?? false;
        this.partialPdf = options.partialPdf;
    }
}
