// Public PAdES API
export {
    signPdf,
    prepareSignature,
    finalizeSignature,
    addLtv,
    addDocTimestamp,
    extendLta,
} from './pades/sign.js';
export { verifyPdf } from './pades/verify.js';
export { createPemSigner, type PemSignerOptions } from './pades/signer.js';
export { PadesError, type PadesErrorCode, type PadesErrorOptions } from './errors.js';

// Built-in RFC 3161 TSA & OCSP/CRL Revocation clients
export { HttpTsaClient, buildTimeStampReq, parseTimeStampResp } from './tsp/client.js';
export {
    HttpRevocationProvider,
    buildOcspRequest,
    isOcspResponseSuccessful,
    type BuildOcspRequestOptions,
    type HttpRevocationProviderOptions,
    type OcspCertIdHashAlgorithm,
} from './revocation/client.js';
export {
    verifyCrlForCertificate,
    verifyCrlSetForCertificate,
    verifyOcspForCertificate,
    type RevocationCheckResult,
    type RevocationStatus,
} from './revocation/verify.js';

// ETSI TS 119 612 EU Trusted Lists (eIDAS TSL) & TS 119 102-2 XML Validation Report
export {
    parseEtsiTrustedList,
    type ParsedTrustedList,
    type ParsedTslService,
    type TslServiceQualifiers,
} from './eidas/tsl.js';
export {
    ETSI_VALIDATION_REPORT_NS,
    formatValidationReportXml,
    type FormatValidationReportOptions,
} from './eidas/report.js';

// Certificate & CMS utilities
export {
    checkNameConstraints,
    parseCertificate,
    pemToDer,
    type ParsedCertificate,
    type ParsedNameConstraints,
    type ParsedSubjectAltName,
} from './asn1/x509.js';
export { parseCmsSignedData, verifyTimestampToken, type ParsedCmsSignedData, type ParsedTstInfo } from './cms/parser.js';

// Types
export type {
    AddDocTimestampOptions,
    AddLtvOptions,
    CmsHashAlgorithmName,
    CommitmentType,
    EidasQualificationLevel,
    EtsiSubIndication,
    EtsiValidationStatus,
    ExtendLtaOptions,
    FieldMdpOptions,
    FinalizeSignatureOptions,
    HashAlgorithmName,
    HttpTsaOptions,
    PadesLevel,
    ParsedQcStatements,
    PdfSignatureSubFilter,
    PreparedSignatureState,
    PrepareSignatureOptions,
    PrepareSignatureResult,
    RevocationProvider,
    SignatureAlgorithm,
    SignaturePolicyOptions,
    SignaturePolicyStoreOptions,
    SignatureVerificationDetail,
    Signer,
    SignerAttributesOptions,
    SignInput,
    SignPdfOptions,
    TimestampVerificationDetail,
    TsaClient,
    ValidationDataBundle,
    VerificationResult,
    VerifyPdfOptions,
    VisibleSignatureImage,
    VisibleSignatureOptions,
} from './pades/types.js';
