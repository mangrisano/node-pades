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

export interface ParsedSubjectAltName {
    dnsNames: string[];
    emails: string[];
    ipAddresses: Buffer[];
    dirNames: Array<Array<Map<string, string>>>;
    otherTagNumbers: number[];
    malformed?: boolean;
}

export interface ParsedNameSubtree {
    type: 'rfc822Name' | 'dNSName' | 'directoryName' | 'iPAddress' | 'other';
    otherTagNumber?: number;
    stringValue?: string;
    dirNameRdns?: Array<Map<string, string>>;
    ipBytes?: Buffer;
}

export interface ParsedNameConstraints {
    permitted: ParsedNameSubtree[];
    excluded: ParsedNameSubtree[];
    malformed?: boolean;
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
    /** Parsed SubjectAltName extension (RFC 5280 §4.2.1.6), if present */
    subjectAltName?: ParsedSubjectAltName;
    /** Parsed NameConstraints extension (RFC 5280 §4.2.1.10), if present */
    nameConstraints?: ParsedNameConstraints;
    /** Parsed CertificatePolicies OIDs (RFC 5280 §4.2.1.4) */
    policyOids: string[];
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
    let subjectAltName: ParsedSubjectAltName | undefined;
    let nameConstraints: ParsedNameConstraints | undefined;
    const policyOids: string[] = [];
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
        OID.SUBJECT_ALT_NAME,
        OID.NAME_CONSTRAINTS,
        OID.CERTIFICATE_POLICIES,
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
                } else if (extOid === OID.SUBJECT_ALT_NAME) {
                    subjectAltName = parseSubjectAltName(valueNode.content);
                } else if (extOid === OID.NAME_CONSTRAINTS) {
                    nameConstraints = parseNameConstraints(valueNode.content);
                } else if (extOid === OID.CERTIFICATE_POLICIES) {
                    parseCertificatePolicies(valueNode.content, policyOids);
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
        subjectAltName,
        nameConstraints,
        policyOids,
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

const OID_EMAIL_ADDRESS = '1.2.840.113549.1.9.1';

function parseCertificatePolicies(content: Buffer, out: string[]): void {
    try {
        const seq = decodeDer(content);
        if (seq.tag !== TAG.SEQUENCE) return;
        for (const polInfo of seq.children) {
            if (polInfo.tag === TAG.SEQUENCE && polInfo.children[0]?.tag === TAG.OID) {
                out.push(decodeOid(polInfo.children[0]!));
            }
        }
    } catch {
        // ignore malformed optional policies
    }
}

/**
 * Decodes an X.501 Name (SEQUENCE OF RDN) into RFC 5280 §7.1 normalized attribute maps
 * (case-insensitive, trimmed/collapsed whitespace, independent of PrintableString vs UTF8String tag).
 */
function parseNormalizedRdns(nameNode: DerNode): Array<Map<string, string>> {
    if (nameNode.tag !== TAG.SEQUENCE) return [];
    const rdns: Array<Map<string, string>> = [];
    for (const rdnSet of nameNode.children) {
        if (rdnSet.tag !== TAG.SET) continue;
        const attrs = new Map<string, string>();
        for (const atv of rdnSet.children) {
            if (atv.tag !== TAG.SEQUENCE || atv.children.length < 2) continue;
            if (atv.children[0]!.tag !== TAG.OID) continue;
            const oid = decodeOid(atv.children[0]!);
            const valNode = atv.children[1]!;
            let normalized: string;
            if (
                valNode.tag === TAG.UTF8_STRING ||
                valNode.tag === TAG.PRINTABLE_STRING ||
                valNode.tag === TAG.IA5_STRING ||
                valNode.tag === 0x14 // TeletexString / T61String
            ) {
                normalized = valNode.content.toString('utf8').trim().replace(/\s+/g, ' ').toLowerCase();
            } else if (valNode.tag === 0x1e && valNode.content.length % 2 === 0) {
                // BMPString (UTF-16BE)
                const swapped = Buffer.alloc(valNode.content.length);
                for (let i = 0; i < valNode.content.length; i += 2) {
                    swapped[i] = valNode.content[i + 1]!;
                    swapped[i + 1] = valNode.content[i]!;
                }
                normalized = swapped.toString('utf16le').trim().replace(/\s+/g, ' ').toLowerCase();
            } else {
                normalized = 'hex:' + valNode.bytes.toString('hex');
            }
            attrs.set(oid, normalized);
        }
        rdns.push(attrs);
    }
    return rdns;
}

function parseSubjectAltName(content: Buffer): ParsedSubjectAltName {
    try {
        const seq = decodeDer(content);
        if (seq.tag !== TAG.SEQUENCE) {
            return { dnsNames: [], emails: [], ipAddresses: [], dirNames: [], otherTagNumbers: [], malformed: true };
        }
        const dnsNames: string[] = [];
        const emails: string[] = [];
        const ipAddresses: Buffer[] = [];
        const dirNames: Array<Array<Map<string, string>>> = [];
        const otherTagNumbers: number[] = [];
        for (const gn of seq.children) {
            if (gn.tagClass !== 2) continue;
            if (gn.tagNumber === 1) emails.push(gn.content.toString('ascii').toLowerCase());
            else if (gn.tagNumber === 2) dnsNames.push(gn.content.toString('ascii').toLowerCase());
            else if (gn.tagNumber === 4 && gn.children[0]?.tag === TAG.SEQUENCE) {
                dirNames.push(parseNormalizedRdns(gn.children[0]!));
            } else if (gn.tagNumber === 7) ipAddresses.push(gn.content);
            else otherTagNumbers.push(gn.tagNumber);
        }
        return { dnsNames, emails, ipAddresses, dirNames, otherTagNumbers };
    } catch {
        return { dnsNames: [], emails: [], ipAddresses: [], dirNames: [], otherTagNumbers: [], malformed: true };
    }
}

function parseGeneralSubtrees(node: DerNode): { subtrees: ParsedNameSubtree[]; malformed: boolean } {
    const out: ParsedNameSubtree[] = [];
    for (const subtree of node.children) {
        if (subtree.tag !== TAG.SEQUENCE || subtree.children.length < 1) {
            return { subtrees: [], malformed: true };
        }
        // RFC 5280 §4.2.1.10: minimum MUST be 0 (omitted in DER) and maximum MUST be absent
        for (let i = 1; i < subtree.children.length; i++) {
            const extra = subtree.children[i]!;
            if (extra.tagClass === 2 && extra.tagNumber === 0) {
                try {
                    if (decodeIntegerBigInt(extra) !== 0n) return { subtrees: [], malformed: true };
                } catch {
                    return { subtrees: [], malformed: true };
                }
            } else {
                return { subtrees: [], malformed: true };
            }
        }
        const base = subtree.children[0]!;
        if (base.tagClass !== 2) {
            return { subtrees: [], malformed: true };
        }
        if (base.tagNumber === 1) {
            out.push({ type: 'rfc822Name', stringValue: base.content.toString('ascii').toLowerCase() });
        } else if (base.tagNumber === 2) {
            out.push({ type: 'dNSName', stringValue: base.content.toString('ascii').toLowerCase() });
        } else if (base.tagNumber === 4 && base.children[0]?.tag === TAG.SEQUENCE) {
            out.push({
                type: 'directoryName',
                dirNameRdns: parseNormalizedRdns(base.children[0]!),
            });
        } else if (base.tagNumber === 7) {
            out.push({ type: 'iPAddress', ipBytes: base.content });
        } else {
            out.push({ type: 'other', otherTagNumber: base.tagNumber });
        }
    }
    return { subtrees: out, malformed: false };
}

function parseNameConstraints(content: Buffer): ParsedNameConstraints {
    try {
        const seq = decodeDer(content);
        if (seq.tag !== TAG.SEQUENCE) return { permitted: [], excluded: [], malformed: true };
        let permitted: ParsedNameSubtree[] = [];
        let excluded: ParsedNameSubtree[] = [];
        for (const child of seq.children) {
            if (child.tagClass === 2 && child.tagNumber === 0) {
                const parsed = parseGeneralSubtrees(child);
                if (parsed.malformed) return { permitted: [], excluded: [], malformed: true };
                permitted = parsed.subtrees;
            } else if (child.tagClass === 2 && child.tagNumber === 1) {
                const parsed = parseGeneralSubtrees(child);
                if (parsed.malformed) return { permitted: [], excluded: [], malformed: true };
                excluded = parsed.subtrees;
            } else {
                return { permitted: [], excluded: [], malformed: true };
            }
        }
        if (permitted.length === 0 && excluded.length === 0) {
            return { permitted: [], excluded: [], malformed: true };
        }
        return { permitted, excluded };
    } catch {
        return { permitted: [], excluded: [], malformed: true };
    }
}

function normalizeDns(s: string): string {
    return s.toLowerCase().replace(/\.+$/, '');
}

function dnsMatchesSubtree(name: string, constraint: string): boolean {
    const n = normalizeDns(name);
    const c = normalizeDns(constraint.startsWith('.') ? constraint.slice(1) : constraint);
    if (c.length === 0) return true;
    return n === c || n.endsWith('.' + c);
}

function emailMatchesSubtree(email: string, constraint: string): boolean {
    if (constraint.includes('@')) return email === constraint;
    const atIdx = email.lastIndexOf('@');
    if (atIdx === -1) return false;
    const domain = email.slice(atIdx + 1);
    return constraint.startsWith('.') ? domain.endsWith(constraint) : domain === constraint;
}

function ipMatchesSubtree(ip: Buffer, constraint: Buffer): boolean {
    if (constraint.length !== ip.length * 2) return false;
    const net = constraint.subarray(0, ip.length);
    const mask = constraint.subarray(ip.length);
    for (let i = 0; i < ip.length; i++) {
        if ((ip[i]! & mask[i]!) !== (net[i]! & mask[i]!)) return false;
    }
    return true;
}

function dirNameMatchesSubtree(
    subjectRdns: Array<Map<string, string>>,
    constraintRdns: Array<Map<string, string>>,
): boolean {
    if (constraintRdns.length > subjectRdns.length) return false;
    for (let i = 0; i < constraintRdns.length; i++) {
        const subMap = subjectRdns[i]!;
        const conMap = constraintRdns[i]!;
        if (subMap.size !== conMap.size) return false;
        for (const [oid, val] of conMap.entries()) {
            if (subMap.get(oid) !== val) return false;
        }
    }
    return true;
}

/**
 * Enforces RFC 5280 §4.2.1.10 / §6.1.3 NameConstraints from a CA certificate against a subordinate certificate.
 */
export function checkNameConstraints(
    cert: ParsedCertificate,
    constraints: ParsedNameConstraints,
): boolean {
    if (constraints.malformed) return false;
    if (cert.subjectAltName?.malformed) return false;

    const subjectRdns = (() => {
        try {
            return parseNormalizedRdns(decodeDer(cert.subjectDer));
        } catch {
            return [];
        }
    })();

    const permDir = constraints.permitted.filter((s) => s.type === 'directoryName' && s.dirNameRdns);
    const exclDir = constraints.excluded.filter((s) => s.type === 'directoryName' && s.dirNameRdns);

    const allDirNames: Array<Array<Map<string, string>>> = [];
    if (subjectRdns.length > 0) allDirNames.push(subjectRdns);
    if (cert.subjectAltName?.dirNames) allDirNames.push(...cert.subjectAltName.dirNames);

    for (const dn of allDirNames) {
        if (permDir.length > 0 && !permDir.some((s) => dirNameMatchesSubtree(dn, s.dirNameRdns!))) {
            return false;
        }
        if (exclDir.some((s) => dirNameMatchesSubtree(dn, s.dirNameRdns!))) {
            return false;
        }
    }

    // Extract emailAddress (1.2.840.113549.1.9.1) from Subject DN per RFC 5280 §4.2.1.10
    const allEmails: string[] = [];
    for (const rdn of subjectRdns) {
        const em = rdn.get(OID_EMAIL_ADDRESS);
        if (em) allEmails.push(em);
    }
    if (cert.subjectAltName?.emails) {
        allEmails.push(...cert.subjectAltName.emails);
    }

    const permEmail = constraints.permitted.filter(
        (s) => s.type === 'rfc822Name' && s.stringValue !== undefined,
    );
    const exclEmail = constraints.excluded.filter(
        (s) => s.type === 'rfc822Name' && s.stringValue !== undefined,
    );
    for (const email of allEmails) {
        if (permEmail.length > 0 && !permEmail.some((s) => emailMatchesSubtree(email, s.stringValue!))) {
            return false;
        }
        if (exclEmail.some((s) => emailMatchesSubtree(email, s.stringValue!))) {
            return false;
        }
    }

    const san = cert.subjectAltName;
    if (san) {
        const permDns = constraints.permitted.filter((s) => s.type === 'dNSName' && s.stringValue !== undefined);
        const exclDns = constraints.excluded.filter((s) => s.type === 'dNSName' && s.stringValue !== undefined);
        for (const dns of san.dnsNames) {
            if (permDns.length > 0 && !permDns.some((s) => dnsMatchesSubtree(dns, s.stringValue!))) return false;
            if (exclDns.some((s) => dnsMatchesSubtree(dns, s.stringValue!))) return false;
        }

        const permIp = constraints.permitted.filter((s) => s.type === 'iPAddress' && s.ipBytes);
        const exclIp = constraints.excluded.filter((s) => s.type === 'iPAddress' && s.ipBytes);
        for (const ip of san.ipAddresses) {
            if (permIp.length > 0 && !permIp.some((s) => ipMatchesSubtree(ip, s.ipBytes!))) return false;
            if (exclIp.some((s) => ipMatchesSubtree(ip, s.ipBytes!))) return false;
        }

        // Fail-closed: if NameConstraints specifies an unsupported GeneralName type present in SAN, reject
        const otherConstraintTags = new Set(
            [...constraints.permitted, ...constraints.excluded]
                .filter((s) => s.type === 'other' && s.otherTagNumber !== undefined)
                .map((s) => s.otherTagNumber!),
        );
        for (const tagNum of san.otherTagNumbers) {
            if (otherConstraintTags.has(tagNum)) return false;
        }
    }

    return true;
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
