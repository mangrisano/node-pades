import { X509Certificate, createHash } from 'node:crypto';
import {
    TAG,
    decodeBitString,
    decodeDer,
    decodeIntegerBigInt,
    decodeOctetString,
    decodeOid,
    encodeAlgorithmIdentifier,
    encodeContext,
    encodeOctetString,
    encodeSequence,
    type DerNode,
} from './der.js';
import { OID, hashNameToOid, type CmsHashAlgorithmName } from './oids.js';

export interface ParsedKeyUsage {
    digitalSignature: boolean;
    contentCommitment: boolean;
    keyCertSign: boolean;
    cRLSign: boolean;
}

export interface ParsedQcStatements {
    /** id-etsi-qcs-QcCompliance (0.4.0.1862.1.1): EU qualified certificate under eIDAS */
    isQualified: boolean;
    /** id-etsi-qcs-QcSSCD (0.4.0.1862.1.4): private key resides in a QSCD */
    isQscd: boolean;
    /** id-etsi-qcs-QcType (0.4.0.1862.1.6): 'esign' | 'eseal' | 'web' */
    qcTypes: Array<'esign' | 'eseal' | 'web'>;
}

export interface ParsedCertificate {
    rawDer: Buffer;
    x509: X509Certificate;
    subject: string;
    issuer: string;
    serialNumberHex: string;
    validFrom: Date;
    validTo: Date;
    /** Raw DER of TBS.issuer Name */
    issuerDer: Buffer;
    /** Raw DER of TBS.subject Name */
    subjectDer: Buffer;
    /** Raw DER of TBS.serialNumber INTEGER (including tag & length) */
    serialNumberDer: Buffer;
    /** Certificate signatureAlgorithm OID (RFC 5280 §4.1.1.2) */
    signatureAlgorithmOid: string;
    /** Raw DER of SubjectPublicKeyInfo */
    spkiDer: Buffer;
    /** Raw subjectPublicKey BIT STRING bytes (without unused-bits prefix) */
    subjectPublicKeyBytes: Buffer;
    /** Subject Key Identifier bytes (RFC 5280 §4.2.1.2) */
    subjectKeyIdentifier?: Buffer;
    /** Whether the certificate contains a BasicConstraints extension (RFC 5280 §4.2.1.9) */
    hasBasicConstraints: boolean;
    /** BasicConstraints CA flag (RFC 5280 §4.2.1.9) */
    isCa: boolean;
    /** BasicConstraints pathLenConstraint, if present */
    pathLenConstraint?: number;
    /** Parsed KeyUsage bits (RFC 5280 §4.2.1.3), undefined if extension absent */
    keyUsage?: ParsedKeyUsage;
    /** True if the certificate contained a KeyUsage extension that could not be parsed (fail-closed) */
    keyUsageMalformed: boolean;
    /** ExtendedKeyUsage purpose OIDs (RFC 5280 §4.2.1.12) */
    extendedKeyUsage: string[];
    /** Whether ExtendedKeyUsage extension is marked critical */
    extendedKeyUsageCritical: boolean;
    /** True if the certificate contains any critical extension not recognized/enforced by this library (RFC 5280 §4.2) */
    hasUnknownCriticalExtension: boolean;
    /** True if the certificate contains id-pkix-ocsp-nocheck (RFC 6960 §4.2.2.2.1) */
    hasOcspNoCheck: boolean;
    /** Parsed ETSI EN 319 412-5 eIDAS QCStatements extension, if present */
    qcStatements?: ParsedQcStatements;
    /** OCSP responder URLs from AIA extension */
    ocspUrls: string[];
    /** CA Issuers URLs from AIA extension */
    caIssuersUrls: string[];
    /** CRL distribution point URLs from CDP extension */
    crlUrls: string[];
    /** SHA-256 fingerprint (uppercase hex) */
    fingerprint256: string;
}

export function pemToDer(input: Buffer | string): Buffer {
    if (Buffer.isBuffer(input)) {
        const str = input.toString('utf8');
        if (str.includes('-----BEGIN')) {
            return pemToDer(str);
        }
        return input;
    }
    const match = /-----BEGIN [^-]+-----([\s\S]+?)-----END [^-]+-----/.exec(input);
    if (!match) {
        throw new Error('Invalid PEM input: missing BEGIN/END markers');
    }
    return Buffer.from(match[1]!.replace(/\s+/g, ''), 'base64');
}

export function parseCertificate(input: Buffer | string): ParsedCertificate {
    const rawDer = pemToDer(input);
    const x509 = new X509Certificate(rawDer);
    const root = decodeDer(rawDer);
    if (root.tag !== TAG.SEQUENCE || root.children.length < 3) {
        throw new Error('Invalid X.509 certificate structure');
    }

    const tbs = root.children[0]!;
    if (tbs.tag !== TAG.SEQUENCE) {
        throw new Error('Invalid X.509 TBSCertificate');
    }

    let idx = 0;
    // Optional [0] EXPLICIT version
    if (tbs.children[idx]?.tagClass === 2 && tbs.children[idx]?.tagNumber === 0) {
        idx++;
    }

    const serialNode = tbs.children[idx++]!;
    const sigAlgNode = tbs.children[idx++]!;
    const signatureAlgorithmOid =
        sigAlgNode?.children[0]?.tag === TAG.OID ? decodeOid(sigAlgNode.children[0]!) : '';
    const issuerNode = tbs.children[idx++]!;
    /* validity */ idx++;
    const subjectNode = tbs.children[idx++]!;
    const spkiNode = tbs.children[idx++]!;

    const spkiBitString = spkiNode.children[1];
    const subjectPublicKeyBytes = spkiBitString ? decodeBitString(spkiBitString) : Buffer.alloc(0);

    const ocspUrls: string[] = [];
    const caIssuersUrls: string[] = [];
    const crlUrls: string[] = [];
    let subjectKeyIdentifier: Buffer | undefined;
    let hasBasicConstraints = false;
    let isCa = false;
    let pathLenConstraint: number | undefined;
    let keyUsage: ParsedKeyUsage | undefined;
    let keyUsageMalformed = false;
    const extendedKeyUsage: string[] = [];
    let extendedKeyUsageCritical = false;
    let hasUnknownCriticalExtension = false;
    let hasOcspNoCheck = false;
    let qcStatements: ParsedQcStatements | undefined;

    const RECOGNIZED_EXTENSIONS = new Set<string>([
        OID.AUTHORITY_INFO_ACCESS,
        OID.CRL_DISTRIBUTION_POINTS,
        OID.SUBJECT_KEY_IDENTIFIER,
        OID.AUTHORITY_KEY_IDENTIFIER,
        OID.BASIC_CONSTRAINTS,
        OID.KEY_USAGE,
        OID.EXTENDED_KEY_USAGE,
        OID.QC_STATEMENTS,
        '2.5.29.17', // SubjectAltName
        '2.5.29.32', // CertificatePolicies
        OID.OCSP_NO_CHECK,
    ]);

    // Look for [3] EXPLICIT extensions
    for (let i = idx; i < tbs.children.length; i++) {
        const child = tbs.children[i]!;
        if (child.tagClass === 2 && child.tagNumber === 3 && child.children[0]) {
            const extSeq = child.children[0]!;
            for (const ext of extSeq.children) {
                if (ext.children.length < 2) continue;
                const extOid = decodeOid(ext.children[0]!);
                let isCritical = false;
                let valueNode = ext.children[1]!;
                if (ext.children.length >= 3 && ext.children[1]!.tag === TAG.BOOLEAN) {
                    isCritical = ext.children[1]!.content[0] !== 0;
                    valueNode = ext.children[2]!;
                }

                if (extOid === OID.AUTHORITY_INFO_ACCESS) {
                    parseAiaExtension(valueNode.content, ocspUrls, caIssuersUrls);
                } else if (extOid === OID.CRL_DISTRIBUTION_POINTS) {
                    parseCdpExtension(valueNode.content, crlUrls);
                } else if (extOid === OID.SUBJECT_KEY_IDENTIFIER) {
                    try {
                        subjectKeyIdentifier = decodeOctetString(decodeDer(valueNode.content));
                    } catch {
                        // ignore malformed
                    }
                } else if (extOid === OID.BASIC_CONSTRAINTS) {
                    hasBasicConstraints = true;
                    const bc = parseBasicConstraints(valueNode.content);
                    isCa = bc.isCa;
                    pathLenConstraint = bc.pathLenConstraint;
                } else if (extOid === OID.KEY_USAGE) {
                    keyUsage = parseKeyUsage(valueNode.content);
                    if (!keyUsage) {
                        keyUsageMalformed = true;
                    }
                } else if (extOid === OID.EXTENDED_KEY_USAGE) {
                    extendedKeyUsageCritical = isCritical;
                    parseExtendedKeyUsage(valueNode.content, extendedKeyUsage);
                } else if (extOid === OID.OCSP_NO_CHECK) {
                    hasOcspNoCheck = true;
                } else if (extOid === OID.QC_STATEMENTS) {
                    qcStatements = parseQcStatements(valueNode.content);
                } else if (isCritical && !RECOGNIZED_EXTENSIONS.has(extOid)) {
                    hasUnknownCriticalExtension = true;
                }
            }
        }
    }

    const fingerprint256 = createHash('sha256').update(rawDer).digest('hex').toUpperCase();

    return {
        rawDer,
        x509,
        subject: x509.subject,
        issuer: x509.issuer,
        serialNumberHex: x509.serialNumber,
        validFrom: new Date(x509.validFrom),
        validTo: new Date(x509.validTo),
        issuerDer: issuerNode.bytes,
        subjectDer: subjectNode.bytes,
        serialNumberDer: serialNode.bytes,
        signatureAlgorithmOid,
        spkiDer: spkiNode.bytes,
        subjectPublicKeyBytes,
        subjectKeyIdentifier,
        hasBasicConstraints,
        isCa,
        pathLenConstraint,
        keyUsage,
        keyUsageMalformed,
        extendedKeyUsage,
        extendedKeyUsageCritical,
        hasUnknownCriticalExtension,
        hasOcspNoCheck,
        qcStatements,
        ocspUrls,
        caIssuersUrls,
        crlUrls,
        fingerprint256,
    };
}

function parseQcStatements(content: Buffer): ParsedQcStatements | undefined {
    try {
        const seq = decodeDer(content);
        if (seq.tag !== TAG.SEQUENCE) return undefined;
        let isQualified = false;
        let isQscd = false;
        const qcTypes: Array<'esign' | 'eseal' | 'web'> = [];

        for (const stmt of seq.children) {
            if (stmt.tag !== TAG.SEQUENCE || stmt.children.length < 1) continue;
            const oid = decodeOid(stmt.children[0]!);
            if (oid === OID.ETSI_QCS_COMPLIANCE) {
                isQualified = true;
            } else if (oid === OID.ETSI_QCS_SSCD) {
                isQscd = true;
            } else if (oid === OID.ETSI_QCS_TYPE && stmt.children[1]?.tag === TAG.SEQUENCE) {
                for (const typeNode of stmt.children[1]!.children) {
                    if (typeNode.tag !== TAG.OID) continue;
                    const typeOid = decodeOid(typeNode);
                    if (typeOid === OID.ETSI_QCT_ESIGN && !qcTypes.includes('esign')) qcTypes.push('esign');
                    else if (typeOid === OID.ETSI_QCT_ESEAL && !qcTypes.includes('eseal')) qcTypes.push('eseal');
                    else if (typeOid === OID.ETSI_QCT_WEB && !qcTypes.includes('web')) qcTypes.push('web');
                }
            }
        }
        return { isQualified, isQscd, qcTypes };
    } catch {
        return undefined;
    }
}

function parseBasicConstraints(content: Buffer): { isCa: boolean; pathLenConstraint?: number } {
    try {
        const seq = decodeDer(content);
        if (seq.tag !== TAG.SEQUENCE) return { isCa: false };
        let isCa = false;
        let pathLenConstraint: number | undefined;
        let idx = 0;
        if (seq.children[idx]?.tag === TAG.BOOLEAN) {
            isCa = seq.children[idx]!.content[0] !== 0;
            idx++;
        }
        if (seq.children[idx]?.tag === TAG.INTEGER) {
            pathLenConstraint = Number(decodeIntegerBigInt(seq.children[idx]!));
        }
        return { isCa, pathLenConstraint };
    } catch {
        return { isCa: false };
    }
}

function parseKeyUsage(content: Buffer): ParsedKeyUsage | undefined {
    try {
        const bitStr = decodeDer(content);
        if (bitStr.tag !== TAG.BIT_STRING || bitStr.content.length < 2) return undefined;
        const b0 = bitStr.content[1]!;
        // RFC 5280 §4.2.1.3 bit numbering (MSB = bit 0):
        // 0: digitalSignature (0x80), 1: contentCommitment/nonRepudiation (0x40),
        // 5: keyCertSign (0x04), 6: cRLSign (0x02)
        return {
            digitalSignature: (b0 & 0x80) !== 0,
            contentCommitment: (b0 & 0x40) !== 0,
            keyCertSign: (b0 & 0x04) !== 0,
            cRLSign: (b0 & 0x02) !== 0,
        };
    } catch {
        return undefined;
    }
}

function parseExtendedKeyUsage(content: Buffer, out: string[]): void {
    try {
        const seq = decodeDer(content);
        for (const item of seq.children) {
            if (item.tag === TAG.OID) {
                out.push(decodeOid(item));
            }
        }
    } catch {
        // ignore malformed
    }
}

function parseAiaExtension(content: Buffer, ocspUrls: string[], caIssuersUrls: string[]): void {
    try {
        const seq = decodeDer(content);
        for (const accessDesc of seq.children) {
            if (accessDesc.children.length < 2) continue;
            const methodOid = decodeOid(accessDesc.children[0]!);
            const location = accessDesc.children[1]!;
            // GeneralName [6] uniformResourceIdentifier (IA5String)
            if (location.tagClass === 2 && location.tagNumber === 6) {
                const url = location.content.toString('ascii');
                if (methodOid === OID.AD_OCSP) ocspUrls.push(url);
                else if (methodOid === OID.AD_CA_ISSUERS) caIssuersUrls.push(url);
            }
        }
    } catch {
        // Ignore malformed optional extension
    }
}

function parseCdpExtension(content: Buffer, crlUrls: string[]): void {
    try {
        const seq = decodeDer(content);
        const collectUris = (node: DerNode): void => {
            if (node.tagClass === 2 && node.tagNumber === 6 && !node.constructed) {
                const url = node.content.toString('ascii');
                if (url.startsWith('http://') || url.startsWith('https://')) {
                    crlUrls.push(url);
                }
                return;
            }
            for (const child of node.children) {
                collectUris(child);
            }
        };
        collectUris(seq);
    } catch {
        // Ignore malformed optional extension
    }
}

/**
 * Builds an ESSCertIDv2 structure (RFC 5035 §4) for CAdES/PAdES signing-certificate-v2.
 * For SHA-256 (default), hashAlgorithm is omitted per RFC 5035 DER rules.
 */
export function buildEssCertIdV2(
    cert: ParsedCertificate,
    hashAlgorithm: CmsHashAlgorithmName = 'sha256',
): Buffer {
    const certHash =
        hashAlgorithm === 'shake256'
            ? createHash('shake256', { outputLength: 64 }).update(cert.rawDer).digest()
            : createHash(hashAlgorithm).update(cert.rawDer).digest();
    const items: Buffer[] = [];
    if (hashAlgorithm !== 'sha256') {
        // RFC 5754 §2: SHA-2 AlgorithmIdentifiers MUST omit parameters (absent, not NULL)
        items.push(encodeAlgorithmIdentifier(hashNameToOid(hashAlgorithm), null));
    }
    items.push(encodeOctetString(certHash));
    // IssuerSerial ::= SEQUENCE { issuer GeneralNames, serialNumber CertificateSerialNumber }
    // GeneralName [4] EXPLICIT directoryName (Name)
    const directoryName = encodeContext(4, cert.issuerDer, true);
    const generalNames = encodeSequence([directoryName]);
    const issuerSerial = encodeSequence([generalNames, cert.serialNumberDer]);
    items.push(issuerSerial);
    return encodeSequence(items);
}
