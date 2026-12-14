export const OID = {
    // Digest algorithms
    SHA1: '1.3.14.3.2.26',
    SHA256: '2.16.840.1.101.3.4.2.1',
    SHA384: '2.16.840.1.101.3.4.2.2',
    SHA512: '2.16.840.1.101.3.4.2.3',
    SHA3_256: '2.16.840.1.101.3.4.2.8',
    SHA3_384: '2.16.840.1.101.3.4.2.9',
    SHA3_512: '2.16.840.1.101.3.4.2.10',
    SHAKE256: '2.16.840.1.101.3.4.2.12',

    // Public key & signature algorithms
    RSA_ENCRYPTION: '1.2.840.113549.1.1.1',
    MD2_WITH_RSA: '1.2.840.113549.1.1.2',
    MD5_WITH_RSA: '1.2.840.113549.1.1.4',
    SHA1_WITH_RSA: '1.2.840.113549.1.1.5',
    DSA_WITH_SHA1: '1.2.840.10040.4.3',
    ECDSA_WITH_SHA1: '1.2.840.10045.4.1',
    SHA256_WITH_RSA: '1.2.840.113549.1.1.11',
    SHA384_WITH_RSA: '1.2.840.113549.1.1.12',
    SHA512_WITH_RSA: '1.2.840.113549.1.1.13',
    RSASSA_PKCS1V15_WITH_SHA3_256: '2.16.840.1.101.3.4.3.14',
    RSASSA_PKCS1V15_WITH_SHA3_384: '2.16.840.1.101.3.4.3.15',
    RSASSA_PKCS1V15_WITH_SHA3_512: '2.16.840.1.101.3.4.3.16',
    RSASSA_PSS: '1.2.840.113549.1.1.10',
    MGF1: '1.2.840.113549.1.1.8',
    EC_PUBLIC_KEY: '1.2.840.10045.2.1',
    ECDSA_WITH_SHA256: '1.2.840.10045.4.3.2',
    ECDSA_WITH_SHA384: '1.2.840.10045.4.3.3',
    ECDSA_WITH_SHA512: '1.2.840.10045.4.3.4',
    ECDSA_WITH_SHA3_256: '2.16.840.1.101.3.4.3.10',
    ECDSA_WITH_SHA3_384: '2.16.840.1.101.3.4.3.11',
    ECDSA_WITH_SHA3_512: '2.16.840.1.101.3.4.3.12',
    ED25519: '1.3.101.112',
    ED448: '1.3.101.113',

    // CMS ContentTypes
    DATA: '1.2.840.113549.1.7.1',
    SIGNED_DATA: '1.2.840.113549.1.7.2',
    TST_INFO: '1.2.840.113549.1.9.16.1.4',

    // CMS / CAdES Attributes
    CONTENT_TYPE: '1.2.840.113549.1.9.3',
    MESSAGE_DIGEST: '1.2.840.113549.1.9.4',
    SIGNING_TIME: '1.2.840.113549.1.9.5',
    SIGNING_CERTIFICATE: '1.2.840.113549.1.9.16.2.12',
    SIGNING_CERTIFICATE_V2: '1.2.840.113549.1.9.16.2.47',
    SIGNATURE_TIMESTAMP_TOKEN: '1.2.840.113549.1.9.16.2.14',
    SIGNATURE_POLICY_ID: '1.2.840.113549.1.9.16.2.15',
    SIGNATURE_POLICY_SPURI: '1.2.840.113549.1.9.16.5.1',
    SIGNATURE_POLICY_USER_NOTICE: '1.2.840.113549.1.9.16.5.2',
    COMMITMENT_TYPE_INDICATION: '1.2.840.113549.1.9.16.2.16',
    CONTENT_TIMESTAMP: '1.2.840.113549.1.9.16.2.20',
    SIGNER_ATTRIBUTES_V2: '0.4.0.19122.1.1',
    SIGNATURE_POLICY_STORE: '0.4.0.19122.1.3',
    TITLE_ATTR: '2.5.4.12',
    CLAIMED_ROLE_ATTR: '2.5.4.72',
    COMMITMENT_PROOF_OF_ORIGIN: '1.2.840.113549.1.9.16.6.1',
    COMMITMENT_PROOF_OF_RECEIPT: '1.2.840.113549.1.9.16.6.2',
    COMMITMENT_PROOF_OF_DELIVERY: '1.2.840.113549.1.9.16.6.3',
    COMMITMENT_PROOF_OF_SENDER: '1.2.840.113549.1.9.16.6.4',
    COMMITMENT_PROOF_OF_APPROVAL: '1.2.840.113549.1.9.16.6.5',
    COMMITMENT_PROOF_OF_CREATION: '1.2.840.113549.1.9.16.6.6',
    CONTENT_HINTS: '1.2.840.113549.1.9.16.2.4',
    CONTENT_IDENTIFIER: '1.2.840.113549.1.9.16.2.7',
    CONTENT_REFERENCE: '1.2.840.113549.1.9.16.2.10',
    SIGNER_LOCATION: '1.2.840.113549.1.9.16.2.17',

    // X.509 Extensions
    SUBJECT_KEY_IDENTIFIER: '2.5.29.14',
    KEY_USAGE: '2.5.29.15',
    SUBJECT_ALT_NAME: '2.5.29.17',
    BASIC_CONSTRAINTS: '2.5.29.19',
    CRL_NUMBER: '2.5.29.20',
    CRL_REASON: '2.5.29.21',
    DELTA_CRL_INDICATOR: '2.5.29.27',
    ISSUING_DISTRIBUTION_POINT: '2.5.29.28',
    NAME_CONSTRAINTS: '2.5.29.30',
    CRL_DISTRIBUTION_POINTS: '2.5.29.31',
    CERTIFICATE_POLICIES: '2.5.29.32',
    AUTHORITY_KEY_IDENTIFIER: '2.5.29.35',
    EXTENDED_KEY_USAGE: '2.5.29.37',
    AUTHORITY_INFO_ACCESS: '1.3.6.1.5.5.7.1.1',
    QC_STATEMENTS: '1.3.6.1.5.5.7.1.3',
    AD_OCSP: '1.3.6.1.5.5.7.48.1',
    AD_CA_ISSUERS: '1.3.6.1.5.5.7.48.2',

    // ETSI EN 319 412-5 eIDAS QCStatements
    ETSI_QCS_COMPLIANCE: '0.4.0.1862.1.1',
    ETSI_QCS_SSCD: '0.4.0.1862.1.4',
    ETSI_QCS_TYPE: '0.4.0.1862.1.6',
    ETSI_QCT_ESIGN: '0.4.0.1862.1.6.1',
    ETSI_QCT_ESEAL: '0.4.0.1862.1.6.2',
    ETSI_QCT_WEB: '0.4.0.1862.1.6.3',

    // Extended Key Usage purposes
    EKU_TIME_STAMPING: '1.3.6.1.5.5.7.3.8',
    EKU_OCSP_SIGNING: '1.3.6.1.5.5.7.3.9',

    // OCSP
    OCSP_BASIC: '1.3.6.1.5.5.7.48.1.1',
    OCSP_NONCE: '1.3.6.1.5.5.7.48.1.2',
    OCSP_NO_CHECK: '1.3.6.1.5.5.7.48.1.5',
} as const;

export type HashAlgorithmName = 'sha256' | 'sha384' | 'sha512' | 'sha3-256' | 'sha3-384' | 'sha3-512';
export type CmsHashAlgorithmName = HashAlgorithmName | 'sha1' | 'shake256';

export function hashNameToOid(hash: CmsHashAlgorithmName): string {
    switch (hash) {
        case 'sha1':
            return OID.SHA1;
        case 'sha256':
            return OID.SHA256;
        case 'sha384':
            return OID.SHA384;
        case 'sha512':
            return OID.SHA512;
        case 'sha3-256':
            return OID.SHA3_256;
        case 'sha3-384':
            return OID.SHA3_384;
        case 'sha3-512':
            return OID.SHA3_512;
        case 'shake256':
            return OID.SHAKE256;
    }
}

export function oidToHashName(oid: string): CmsHashAlgorithmName | undefined {
    switch (oid) {
        case OID.SHA1:
            return 'sha1';
        case OID.SHA256:
            return 'sha256';
        case OID.SHA384:
            return 'sha384';
        case OID.SHA512:
            return 'sha512';
        case OID.SHA3_256:
            return 'sha3-256';
        case OID.SHA3_384:
            return 'sha3-384';
        case OID.SHA3_512:
            return 'sha3-512';
        case OID.SHAKE256:
            return 'shake256';
        default:
            return undefined;
    }
}

export function hashByteLength(hash: CmsHashAlgorithmName): number {
    switch (hash) {
        case 'sha1':
            return 20;
        case 'sha256':
        case 'sha3-256':
            return 32;
        case 'sha384':
        case 'sha3-384':
            return 48;
        case 'sha512':
        case 'sha3-512':
        case 'shake256':
            return 64;
    }
}
