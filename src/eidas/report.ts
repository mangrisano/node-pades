import { hashNameToOid, type CmsHashAlgorithmName } from '../asn1/oids.js';
import type {
    EidasQualificationLevel,
    EtsiSubIndication,
    EtsiValidationStatus,
    SignatureVerificationDetail,
    VerificationResult,
} from '../pades/types.js';

export const ETSI_VALIDATION_REPORT_NS = 'http://uri.etsi.org/19102/v1.4.1#';

export interface FormatValidationReportOptions {
    /** Validation timestamp to record in `<vr:ValidationTime>` (defaults to `result.validationTime`) */
    validationTime?: Date;
    /** Optional document identifier/filename recorded in report metadata */
    documentName?: string;
}

const MAIN_INDICATION_URI: Record<EtsiValidationStatus, string> = {
    TOTAL_PASSED: 'urn:etsi:019102:mainindication:total-passed',
    TOTAL_FAILED: 'urn:etsi:019102:mainindication:total-failed',
    INDETERMINATE: 'urn:etsi:019102:mainindication:indeterminate',
};

const SUB_INDICATION_URI: Record<EtsiSubIndication, string> = {
    FORMAT_FAILURE: 'urn:etsi:019102:subindication:FORMAT_FAILURE',
    HASH_FAILURE: 'urn:etsi:019102:subindication:HASH_FAILURE',
    SIG_CRYPTO_FAILURE: 'urn:etsi:019102:subindication:SIG_CRYPTO_FAILURE',
    REVOKED: 'urn:etsi:019102:subindication:REVOKED',
    REVOKED_NO_POE: 'urn:etsi:019102:subindication:REVOKED_NO_POE',
    REVOKED_CA_NO_POE: 'urn:etsi:019102:subindication:REVOKED_CA_NO_POE',
    NOT_YET_VALID: 'urn:etsi:019102:subindication:NOT_YET_VALID',
    TIMESTAMP_ORDER_FAILURE: 'urn:etsi:019102:subindication:TIMESTAMP_ORDER_FAILURE',
    REVOCATION_OUT_OF_BOUNDS_NO_POE: 'urn:etsi:019102:subindication:REVOCATION_OUT_OF_BOUNDS_NO_POE',
    OUT_OF_BOUNDS_NO_POE: 'urn:etsi:019102:subindication:OUT_OF_BOUNDS_NO_POE',
    OUT_OF_BOUNDS_NOT_REVOKED: 'urn:etsi:019102:subindication:CUSTOM',
    CRYPTO_CONSTRAINTS_FAILURE: 'urn:etsi:019102:subindication:CRYPTO_CONSTRAINTS_FAILURE',
    NO_CERTIFICATE_CHAIN_FOUND: 'urn:etsi:019102:subindication:NO_CERTIFICATE_CHAIN_FOUND',
    CERTIFICATE_CHAIN_GENERAL_FAILURE: 'urn:etsi:019102:subindication:CERTIFICATE_CHAIN_GENERAL_FAILURE',
    TRY_LATER: 'urn:etsi:019102:subindication:TRY_LATER',
    NO_POE: 'urn:etsi:019102:subindication:NO_POE',
    GENERIC: 'urn:etsi:019102:subindication:CUSTOM',
};

const QUALIFICATION_URI: Record<EidasQualificationLevel, string> = {
    QES: 'urn:etsi:019102:signatureQuality:QES',
    QSeal: 'urn:etsi:019102:signatureQuality:QSeal',
    'AdES-QC': 'urn:etsi:019102:signatureQuality:AdES-QC',
    AdES: 'urn:etsi:019102:signatureQuality:AdES',
};

/**
 * Escapes XML 1.0 special characters and strips illegal XML 1.0 control characters.
 */
function escapeXml(raw: string): string {
    const clean = raw.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\uD800-\uDFFF\uFFFE\uFFFF]/gu, '');
    return clean
        .replace(/&/g, '&amp;')
        .replace(/\r/g, '&#13;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&apos;');
}

function formatReportDataItem(typeUri: string, value: string): string {
    return [
        `          <vr:ReportData>`,
        `            <vr:Type>${escapeXml(typeUri)}</vr:Type>`,
        `            <vr:Value>${escapeXml(value)}</vr:Value>`,
        `          </vr:ReportData>`,
    ].join('\n');
}

function formatDigest({ algorithm, value }: { algorithm: CmsHashAlgorithmName; value: string }): string {
    return `<vr:DigestAlgAndValue><ds:DigestMethod Algorithm="urn:oid:${hashNameToOid(algorithm)}"/>` +
        `<ds:DigestValue>${escapeXml(value)}</ds:DigestValue></vr:DigestAlgAndValue>`;
}

function validationObject(objects: Map<string, string>, type: 'certificate' | 'timestamp', digest: string): string {
    const id = `${type}-${Buffer.from(digest, 'base64').toString('hex')}`;
    objects.set(id, [
        `    <vr:ValidationObject id="${id}">`,
        `      <vr:ObjectType>urn:etsi:019102:validationObject:${type}</vr:ObjectType>`,
        `      <vr:ValidationObjectRepresentation>${formatDigest({ algorithm: 'sha256', value: digest })}</vr:ValidationObjectRepresentation>`,
        `    </vr:ValidationObject>`,
    ].join('\n'));
    return id;
}

function formatConstraint(name: string, passed: boolean): string {
    const status = passed ? 'passed' : 'failed';
    return [
        `      <vr:ValidationConstraint>`,
        `        <vr:ValidationConstraintIdentifier>urn:node-pades:constraint:${name}</vr:ValidationConstraintIdentifier>`,
        `        <vr:ConstraintStatus><vr:Status>urn:etsi:019102:constraintStatus:applied</vr:Status></vr:ConstraintStatus>`,
        `        <vr:ValidationStatus><vr:MainIndication>urn:etsi:019102:mainindication:${status}</vr:MainIndication></vr:ValidationStatus>`,
        `      </vr:ValidationConstraint>`,
    ].join('\n');
}

function formatAttributes(sig: SignatureVerificationDetail, objects: Map<string, string>, certId?: string): string {
    const lines = ['    <vr:SignatureAttributes>'];
    const refs = sig.reportEvidence?.certificateRefs;
    if (refs?.length) {
        lines.push('      <vr:SigningCertificate Signed="true">');
        for (const [index, ref] of refs.entries()) {
            if (index === 0 && certId && sig.essCertIdValid) {
                lines.push(`        <vr:AttributeObject VOReference="${certId}"/>`);
            } else {
                lines.push(`        <vr:CertID><ds:DigestMethod Algorithm="urn:oid:${escapeXml(ref.algorithmOid)}"/>` +
                    `<ds:DigestValue>${escapeXml(ref.value)}</ds:DigestValue></vr:CertID>`);
            }
        }
        lines.push('      </vr:SigningCertificate>');
    }
    const time = /^D:(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(sig.signingDate ?? '');
    if (time) {
        const iso = `${time[1]}-${time[2]}-${time[3]}T${time[4]}:${time[5]}:${time[6]}Z`;
        if (Number.isFinite(Date.parse(iso)) && new Date(iso).toISOString() === iso.replace('Z', '.000Z') && time[1] !== '0000') {
            lines.push(`      <vr:SigningTime Signed="true"><vr:Time>${iso}</vr:Time></vr:SigningTime>`);
        }
    }
    if (sig.signaturePolicyOid) {
        lines.push(`      <vr:SigPolicyIdentifier Signed="true"><vr:SigPolicyId>urn:oid:${escapeXml(sig.signaturePolicyOid)}</vr:SigPolicyId></vr:SigPolicyIdentifier>`);
    }
    if (sig.commitmentTypeOid) {
        lines.push(`      <vr:CommitmentTypeIndication Signed="true"><vr:CommitmentTypeIdentifier>urn:oid:${escapeXml(sig.commitmentTypeOid)}</vr:CommitmentTypeIdentifier></vr:CommitmentTypeIndication>`);
    }
    if (sig.reportEvidence?.messageDigest) {
        lines.push(`      <vr:MessageDigest Signed="true"><vr:Digest>${escapeXml(sig.reportEvidence.messageDigest)}</vr:Digest></vr:MessageDigest>`);
    }
    for (const [tag, timestamp] of [
        ['AllDataObjectsTimeStamp', sig.contentTimestamp],
        [sig.isDocTimestamp ? 'DocTimeStamp' : 'SignatureTimeStamp', sig.timestamp],
    ] as const) {
        if (!timestamp?.genTime) continue;
        lines.push(`      <vr:${tag} Signed="${tag === 'AllDataObjectsTimeStamp'}">`);
        if (timestamp.tokenDigest) {
            const id = validationObject(objects, 'timestamp', timestamp.tokenDigest);
            lines.push(`        <vr:AttributeObject VOReference="${id}"/>`);
        }
        lines.push(`        <vr:TimeStampValue>${timestamp.genTime.toISOString()}</vr:TimeStampValue>`, `      </vr:${tag}>`);
    }
    for (const [tag, value] of [
        ['SubFilter', sig.subFilter], ['Reason', sig.reason], ['Name', sig.name], ['ContactInfo', sig.contactInfo],
    ]) {
        if (value) lines.push(`      <vr:${tag} Signed="true"><vr:${tag}Element>${escapeXml(value)}</vr:${tag}Element></vr:${tag}>`);
    }
    lines.push(`      <vr:ByteRange>${escapeXml(sig.byteRange.join(' '))}</vr:ByteRange>`, '    </vr:SignatureAttributes>');
    return lines.join('\n');
}

function formatSignatureReport(
    sig: SignatureVerificationDetail,
    idx: number,
    validationTimeIso: string,
    objects: Map<string, string>,
    documentName?: string,
): string {
    const lines: string[] = [];
    const sigId = `SIG-${idx + 1}`;
    const evidence = sig.reportEvidence;
    lines.push(`  <vr:SignatureValidationReport>`);
    lines.push(`    <vr:SignatureIdentifier id="${sigId}">`);
    if (evidence?.signature) lines.push(`      ${formatDigest(evidence.signature)}`);
    lines.push(`      <vr:HashOnly>false</vr:HashOnly>`);
    lines.push(`      <vr:DocHashOnly>false</vr:DocHashOnly>`);
    lines.push(`      <vr:DAIdentifier>${escapeXml(sig.fieldName)}</vr:DAIdentifier>`);
    lines.push(`    </vr:SignatureIdentifier>`);
    const constraints: string[] = [];
    if (sig.isDocTimestamp && evidence && sig.timestamp) {
        constraints.push(formatConstraint('timestamp-token', sig.timestamp.valid));
    } else {
        if (evidence?.document) constraints.push(formatConstraint('integrity', sig.integrityValid));
        if (evidence?.cryptoChecked) constraints.push(formatConstraint('cryptographic-verification', sig.cryptoValid));
    }
    if (sig.chainTrusted !== undefined) constraints.push(formatConstraint('trusted-chain', sig.chainTrusted));
    if (constraints.length) {
        lines.push('    <vr:ValidationConstraintsEvaluationReport>', ...constraints, '    </vr:ValidationConstraintsEvaluationReport>');
    }

    const bestTimeIso = sig.isDocTimestamp && sig.status !== 'TOTAL_PASSED'
        ? validationTimeIso : sig.bestSignatureTime?.toISOString() ?? validationTimeIso;
    lines.push(`    <vr:ValidationTimeInfo>`);
    lines.push(`      <vr:ValidationTime>${validationTimeIso}</vr:ValidationTime>`);
    lines.push(`      <vr:BestSignatureTime>`);
    lines.push(`        <vr:POETime>${bestTimeIso}</vr:POETime>`);
    lines.push(`        <vr:TypeOfProof>urn:etsi:019102:poetype:validation</vr:TypeOfProof>`);
    lines.push(`      </vr:BestSignatureTime>`);
    lines.push(`    </vr:ValidationTimeInfo>`);

    if (evidence?.document) {
        lines.push(`    <vr:SignersDocument>${formatDigest(evidence.document)}</vr:SignersDocument>`);
    }
    let certId: string | undefined;
    if (sig.signerCertificate) {
        const digest = Buffer.from(sig.signerCertificate.fingerprint256, 'hex').toString('base64');
        certId = validationObject(objects, 'certificate', digest);
    }
    lines.push(formatAttributes(sig, objects, certId));
    if (certId && sig.signerCertificate) {
        lines.push(`    <vr:SignerInformation>`);
        lines.push(`      <vr:SignerCertificate VOReference="${certId}"/>`);
        lines.push(`      <vr:Signer>${escapeXml(sig.signerCertificate.subject)}</vr:Signer>`);
        lines.push(`    </vr:SignerInformation>`);
    }

    if (sig.signerCertificate?.eidasQualification) {
        lines.push(`    <vr:SignatureQuality>`);
        lines.push(
            `      <vr:SignatureQualityInformation>${QUALIFICATION_URI[sig.signerCertificate.eidasQualification]}</vr:SignatureQualityInformation>`,
        );
        lines.push(`    </vr:SignatureQuality>`);
    }

    lines.push(`    <vr:SignatureValidationStatus>`);
    lines.push(`      <vr:MainIndication>${MAIN_INDICATION_URI[sig.status]}</vr:MainIndication>`);
    if (sig.subIndication) {
        lines.push(`      <vr:SubIndication>${SUB_INDICATION_URI[sig.subIndication]}</vr:SubIndication>`);
    }

    const reportDataItems: string[] = [];
    if (sig.subIndication === 'GENERIC' || sig.subIndication === 'OUT_OF_BOUNDS_NOT_REVOKED') {
        reportDataItems.push(formatReportDataItem('urn:node-pades:sub-indication', sig.subIndication));
    }
    if (sig.detectedLevel) {
        reportDataItems.push(formatReportDataItem('urn:node-pades:pades-level', sig.detectedLevel));
    }
    if (documentName) {
        reportDataItems.push(formatReportDataItem('urn:node-pades:document-name', documentName));
    }
    if (sig.signerCertificate) {
        reportDataItems.push(
            formatReportDataItem('urn:node-pades:signer:subject', sig.signerCertificate.subject),
            formatReportDataItem('urn:node-pades:signer:issuer', sig.signerCertificate.issuer),
            formatReportDataItem('urn:node-pades:signer:serial', sig.signerCertificate.serialNumber),
            formatReportDataItem(
                'urn:node-pades:signer:sha256-fingerprint',
                sig.signerCertificate.fingerprint256,
            ),
        );
    }
    for (const err of sig.errors) {
        reportDataItems.push(formatReportDataItem('urn:node-pades:validation:error', err));
    }
    for (const warn of sig.warnings) {
        reportDataItems.push(formatReportDataItem('urn:node-pades:validation:warning', warn));
    }

    for (const rev of evidence?.revocations ?? []) {
        const revokedId = validationObject(objects, 'certificate', Buffer.from(rev.fingerprint256, 'hex').toString('base64'));
        lines.push(`      <vr:AssociatedValidationReportData><vr:RevocationStatusInformation>`);
        lines.push(`        <vr:ValidationObjectId VOReference="${revokedId}"/>`);
        lines.push(`        <vr:RevocationTime>${rev.time.toISOString()}</vr:RevocationTime>`);
        lines.push(`      </vr:RevocationStatusInformation></vr:AssociatedValidationReportData>`);
    }
    if (reportDataItems.length > 0) {
        lines.push(`      <vr:AssociatedValidationReportData>`);
        lines.push(`        <vr:AdditionalValidationReportData>`);
        lines.push(...reportDataItems);
        lines.push(`        </vr:AdditionalValidationReportData>`);
        lines.push(`      </vr:AssociatedValidationReportData>`);
    }
    lines.push(`    </vr:SignatureValidationStatus>`);
    lines.push(`  </vr:SignatureValidationReport>`);
    return lines.join('\n');
}

/**
 * Formats a `VerificationResult` from `verifyPdf()` as an ETSI TS 119 102-2 V1.4.1 XML Validation Report.
 */
export function formatValidationReportXml(
    result: VerificationResult,
    options?: FormatValidationReportOptions,
): string {
    const validationTimeIso = (options?.validationTime ?? result.validationTime ?? new Date()).toISOString();
    const objects = new Map<string, string>();
    const body = result.signatures.map((sig, i) =>
        formatSignatureReport(sig, i, validationTimeIso, objects, options?.documentName));
    if (!body.length) {
        body.push(
            '  <vr:SignatureValidationReport>',
            '    <vr:SignatureValidationStatus>',
            `      <vr:MainIndication>${MAIN_INDICATION_URI.TOTAL_FAILED}</vr:MainIndication>`,
            `      <vr:SubIndication>${SUB_INDICATION_URI.FORMAT_FAILURE}</vr:SubIndication>`,
            '      <vr:AssociatedValidationReportData><vr:AdditionalValidationReportData>',
            ...(options?.documentName ? [formatReportDataItem('urn:node-pades:document-name', options.documentName)] : []),
            formatReportDataItem('urn:node-pades:validation:error', 'Document contains no digital signatures'),
            '      </vr:AdditionalValidationReportData></vr:AssociatedValidationReportData>',
            '    </vr:SignatureValidationStatus>',
            '  </vr:SignatureValidationReport>',
        );
    }
    if (objects.size) body.push('  <vr:SignatureValidationObjects>', ...objects.values(), '  </vr:SignatureValidationObjects>');

    return [
        `<?xml version="1.0" encoding="UTF-8"?>`,
        `<vr:ValidationReport xmlns:vr="${ETSI_VALIDATION_REPORT_NS}" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">`,
        ...body,
        `</vr:ValidationReport>`,
        '',
    ].join('\n');
}
