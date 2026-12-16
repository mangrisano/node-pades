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
    TIMESTAMP_ORDER_FAILURE: 'urn:etsi:019102:subindication:TIMESTAMP_ORDER_FAILURE',
    REVOCATION_OUT_OF_BOUNDS_NO_POE: 'urn:etsi:019102:subindication:REVOCATION_OUT_OF_BOUNDS_NO_POE',
    OUT_OF_BOUNDS_NO_POE: 'urn:etsi:019102:subindication:OUT_OF_BOUNDS_NO_POE',
    OUT_OF_BOUNDS_NOT_REVOKED: 'urn:etsi:019102:subindication:OUT_OF_BOUNDS_NOT_REVOKED',
    CRYPTO_CONSTRAINTS_FAILURE: 'urn:etsi:019102:subindication:CRYPTO_CONSTRAINTS_FAILURE',
    NO_CERTIFICATE_CHAIN_FOUND: 'urn:etsi:019102:subindication:NO_CERTIFICATE_CHAIN_FOUND',
    CERTIFICATE_CHAIN_GENERAL_FAILURE: 'urn:etsi:019102:subindication:CERTIFICATE_CHAIN_GENERAL_FAILURE',
    TRY_LATER: 'urn:etsi:019102:subindication:TRY_LATER',
    NO_POE: 'urn:etsi:019102:subindication:NO_POE',
    GENERIC: 'urn:etsi:019102:subindication:GENERIC',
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
    // Strip illegal XML 1.0 C0 control characters (except TAB 0x09, LF 0x0A, CR 0x0D)
    const clean = raw.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
    return clean
        .replace(/&/g, '&amp;')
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

function formatSignatureReport(
    sig: SignatureVerificationDetail,
    idx: number,
    validationTimeIso: string,
    documentName?: string,
): string {
    const lines: string[] = [];
    const sigId = `SIG-${idx + 1}`;
    // Exact ETSI TS 119 102-2 SignatureValidationReportType xs:sequence order:
    // SignatureIdentifier -> ValidationTimeInfo -> SignatureAttributes -> SignatureQuality -> SignatureValidationStatus
    lines.push(`  <vr:SignatureValidationReport>`);
    lines.push(`    <vr:SignatureIdentifier id="${sigId}">`);
    lines.push(`      <vr:HashOnly>false</vr:HashOnly>`);
    lines.push(`      <vr:DocHashOnly>false</vr:DocHashOnly>`);
    lines.push(`      <vr:DAIdentifier>${escapeXml(sig.fieldName)}</vr:DAIdentifier>`);
    lines.push(`    </vr:SignatureIdentifier>`);

    const bestTimeIso = (sig.bestSignatureTime ?? new Date(validationTimeIso)).toISOString();
    lines.push(`    <vr:ValidationTimeInfo>`);
    lines.push(`      <vr:ValidationTime>${validationTimeIso}</vr:ValidationTime>`);
    lines.push(`      <vr:BestSignatureTime>`);
    lines.push(`        <vr:POETime>${bestTimeIso}</vr:POETime>`);
    lines.push(`        <vr:TypeOfProof>urn:etsi:019102:poetype:validation</vr:TypeOfProof>`);
    lines.push(`      </vr:BestSignatureTime>`);
    lines.push(`    </vr:ValidationTimeInfo>`);

    if (sig.signaturePolicyOid || sig.commitmentTypeOid) {
        lines.push(`    <vr:SignatureAttributes>`);
        if (sig.signaturePolicyOid) {
            lines.push(`      <vr:SigPolicyIdentifier>`);
            lines.push(`        <vr:SigPolicyId>urn:oid:${escapeXml(sig.signaturePolicyOid)}</vr:SigPolicyId>`);
            lines.push(`      </vr:SigPolicyIdentifier>`);
        }
        if (sig.commitmentTypeOid) {
            lines.push(`      <vr:CommitmentTypeIndication>`);
            lines.push(
                `        <vr:CommitmentTypeIdentifier>urn:oid:${escapeXml(sig.commitmentTypeOid)}</vr:CommitmentTypeIdentifier>`,
            );
            lines.push(`      </vr:CommitmentTypeIndication>`);
        }
        lines.push(`    </vr:SignatureAttributes>`);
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
    const signatures =
        result.signatures.length > 0
            ? result.signatures
            : [
                  {
                      fieldName: 'NONE',
                      subFilter: '',
                      isDocTimestamp: false,
                      valid: false,
                      status: 'TOTAL_FAILED' as const,
                      subIndication: 'FORMAT_FAILURE' as const,
                      integrityValid: false,
                      cryptoValid: false,
                      coversWholeDocument: false,
                      essCertIdValid: false,
                      byteRange: [0, 0, 0, 0] as [number, number, number, number],
                      errors: ['Document contains no digital signatures'],
                      warnings: [],
                  },
              ];

    const body = signatures
        .map((sig, i) => formatSignatureReport(sig, i, validationTimeIso, options?.documentName))
        .join('\n');

    return [
        `<?xml version="1.0" encoding="UTF-8"?>`,
        `<vr:ValidationReport xmlns:vr="${ETSI_VALIDATION_REPORT_NS}">`,
        body,
        `</vr:ValidationReport>`,
        '',
    ].join('\n');
}
