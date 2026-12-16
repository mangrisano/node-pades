import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, onTestFailed } from 'vitest';
import {
    createPemSigner, formatValidationReportXml, parseCmsSignedData, signPdf, verifyPdf,
    type VerificationResult,
} from '../src/index.js';
import { extractSignedBytes } from '../src/pdf/incremental.js';
import { encodeOid } from '../src/asn1/der.js';
import { OID } from '../src/asn1/oids.js';
import { extractExistingSignatures, parsePdfDocument } from '../src/pdf/parser.js';
import {
    createClassicPdf, createMockRevocationProvider, createMockTsaClient, createTestPki, type TestPki,
} from './helpers/pki.js';

const root = '/*[local-name()="ValidationReport"]';
const signatures = `${root}/*[local-name()="SignatureValidationReport"]`;
const ns = 'http://uri.etsi.org/19102/v1.4.1#';
const xmlOptions = {
    encoding: 'utf8', timeout: 10000,
    env: { ...process.env, XML_CATALOG_FILES: pathToFileURL(resolve('tests/xml/target/catalog.xml')).href },
} as const;

function validate(xml: string, expectedError?: string) {
    const result = spawnSync('xmllint', [
        '--nonet', '--noout', '--schema', 'tests/xml/target/1910202xmlSchema.xsd', '-',
    ], { ...xmlOptions, input: xml });
    if (result.error) throw result.error;
    expect(result.status, result.stderr).toBe(expectedError ? 3 : 0);
    if (expectedError) expect(result.stderr).toContain(expectedError);
    else expect(result.stderr.trim()).toBe('- validates');
}

let pki: TestPki;
let lastXml: string | undefined;

function xpath(xml: string, expression: string): string {
    const file = resolve(pki.dir, 'report.xml');
    if (xml !== lastXml) {
        writeFileSync(file, xml);
        lastXml = xml;
    }
    return execFileSync('xmllint', ['--nonet', '--xpath', `string(${expression})`, file], xmlOptions).replace(/\n$/, '');
}

function checkStatus(xml: string, report: VerificationResult) {
    expect(xpath(xml, `namespace-uri(${root})`)).toBe(ns);
    expect(xpath(xml, `count(${signatures})`)).toBe(String(report.signatures.length));
    for (const [index, sig] of report.signatures.entries()) {
        const status = `${signatures}[${index + 1}]/*[local-name()="SignatureValidationStatus"]`;
        expect(xpath(xml, `${status}/*[local-name()="MainIndication"]`), 'MainIndication mismatch').toBe(
            `urn:etsi:019102:mainindication:${sig.status.toLowerCase().replace('_', '-')}`,
        );
        expect(xpath(xml, `${status}/*[local-name()="SubIndication"]`)).toBe(
            sig.subIndication ? `urn:etsi:019102:subindication:${sig.subIndication}` : '',
        );
    }
}

function digest(data: Buffer) {
    return createHash('sha256').update(data).digest('base64');
}

describe('ETSI TS 119 102-2 V1.4.1', () => {
    let signed: Buffer;
    let verified: VerificationResult;
    beforeAll(async () => {
        pki = createTestPki();
        lastXml = undefined;
        signed = await signPdf(createClassicPdf(), {
            level: 'B-B', fieldName: 'Approval <A>&"1"',
            signer: createPemSigner({
                certificate: pki.rsaSignerCertPem, privateKey: pki.rsaSignerKeyPem, certificateChain: [pki.rootCertPem],
            }),
            signaturePolicy: {
                oid: '1.2.3.4', hashAlgorithm: 'sha256', hashValue: createHash('sha256').update('policy').digest(),
            },
            commitmentType: 'proofOfApproval',
        });
        verified = verifyPdf(signed, { trustedCertificates: [pki.rootCertPem] });
        expect(verified.status).toBe('TOTAL_PASSED');
    });
    afterAll(() => pki?.cleanup());

    it('round-trips UTC, policy, commitment, field and document names', () => {
        const documentName = `a<&"'>\u03a9\ud83d\udcc4.pdf`;
        const validationTime = new Date('2026-01-02T04:05:06.789+01:00');
        const xml = formatValidationReportXml(verified, { validationTime, documentName });
        validate(xml);
        checkStatus(xml, verified);
        expect(xpath(xml, '//*[local-name()="DAIdentifier"]')).toBe(verified.signatures[0]!.fieldName);
        expect(xpath(xml, '//*[local-name()="ReportData"][*[local-name()="Type"]="urn:node-pades:document-name"]/*[local-name()="Value"]')).toBe(documentName);
        expect(xpath(xml, '//*[local-name()="ValidationTime"]')).toBe(validationTime.toISOString());
        expect(xpath(xml, '//*[local-name()="POETime"]')).toBe(validationTime.toISOString());
        expect(xpath(xml, '//*[local-name()="SigPolicyId"]')).toBe('urn:oid:1.2.3.4');
        expect(xpath(xml, '//*[local-name()="CommitmentTypeIdentifier"]')).toBe(`urn:oid:${verified.signatures[0]!.commitmentTypeOid}`);
        for (const tag of ['SigPolicyIdentifier', 'CommitmentTypeIndication', 'MessageDigest', 'SigningCertificate']) {
            expect(xpath(xml, `//*[local-name()="${tag}"]/@Signed`)).toBe('true');
        }
    });

    it('keeps XML 1.0 legal for noncharacters and isolated surrogates', () => {
        const xml = formatValidationReportXml(verified, { documentName: 'a\u0000\ufffe\uffff\ud800b' });
        validate(xml);
        expect(xml).toContain('<vr:Value>ab</vr:Value>');
    });

    it('binds multiple approvals and a document timestamp to their actual bytes and certificates', async () => {
        const pdf = await signPdf(signed, {
            level: 'B-LTA', fieldName: 'Approval2', tsa: createMockTsaClient(pki),
            revocationProvider: createMockRevocationProvider(pki),
            signer: createPemSigner({
                certificate: pki.ecSignerCertPem, privateKey: pki.ecSignerKeyPem, certificateChain: [pki.rootCertPem],
            }),
        });
        const report = verifyPdf(pdf, { trustedCertificates: [pki.rootCertPem] });
        onTestFailed(() => {
            console.error('Synthetic XML validation case', {
                pdfSha256: digest(pdf), validationTime: report.validationTime.toISOString(),
                signatures: report.signatures.map(({ fieldName, byteRange, status }) => ({
                    fieldName, revisionEnd: byteRange[2] + byteRange[3], status,
                })),
            });
        });
        expect(report.status).toBe('TOTAL_PASSED');
        expect(report.signatures).toHaveLength(3);
        const xml = formatValidationReportXml(report);
        validate(xml);
        checkStatus(xml, report);
        const extracted = extractExistingSignatures(parsePdfDocument(pdf));
        for (const [index, sig] of report.signatures.entries()) {
            const cms = parseCmsSignedData(extracted[index]!.contentsDer);
            const path = `${signatures}[${index + 1}]`;
            const id = `${path}/*[local-name()="SignatureIdentifier"]`;
            expect(xpath(xml, `${id}/@id`)).toBe(`SIG-${index + 1}`);
            expect(xpath(xml, `${id}/*[local-name()="DAIdentifier"]`)).toBe(sig.fieldName);
            expect(xpath(xml, `${id}//*[local-name()="DigestValue"]`)).toBe(digest(cms.signerInfo.signedAttrsRawSet!));
            expect(xpath(xml, `${id}//*[local-name()="DigestMethod"]/@Algorithm`)).toBe('urn:oid:2.16.840.1.101.3.4.2.1');
            expect(xpath(xml, `${path}/*[local-name()="SignersDocument"]//*[local-name()="DigestValue"]`))
                .toBe(digest(extractSignedBytes(pdf, sig.byteRange)));
            expect(xpath(xml, `${path}//*[local-name()="ByteRange"]`)).toBe(sig.byteRange.join(' '));
            expect(xpath(xml, `${path}//*[local-name()="POETime"]`)).toBe((sig.bestSignatureTime ?? report.validationTime).toISOString());
            const ref = `${path}/*[local-name()="SignerInformation"]/*[local-name()="SignerCertificate"]/@VOReference`;
            const object = `//*[local-name()="ValidationObject"][@id=${ref}]`;
            expect(xpath(xml, `count(${object})`)).toBe('1');
            expect(xpath(xml, `${object}//*[local-name()="DigestValue"]`)).toBe(digest(cms.signerCertificate!.rawDer));
            expect(xpath(xml, `${path}//*[local-name()="SigningCertificate"]/*/@VOReference`)).toBe(xpath(xml, ref));
        }
        for (const tag of ['SignatureTimeStamp', 'DocTimeStamp']) {
            const stamp = `${signatures}[${tag === 'DocTimeStamp' ? 3 : 2}]//*[local-name()="${tag}"]`;
            expect(xpath(xml, `count(${stamp})`)).toBe('1');
            const ref = `${stamp}/*[local-name()="AttributeObject"]/@VOReference`;
            expect(xpath(xml, `//*[local-name()="ValidationObject"][@id=${ref}]/*[local-name()="ObjectType"]`))
                .toBe('urn:etsi:019102:validationObject:timestamp');
            const token = tag === 'DocTimeStamp' ? extracted[2]!.contentsDer
                : parseCmsSignedData(extracted[1]!.contentsDer).signerInfo.signatureTimestampTokenDer!;
            expect(xpath(xml, `//*[local-name()="ValidationObject"][@id=${ref}]//*[local-name()="DigestValue"]`))
                .toBe(digest(token));
            expect(xpath(xml, `${stamp}/*[local-name()="TimeStampValue"]`))
                .toBe(report.signatures[tag === 'DocTimeStamp' ? 2 : 1]!.timestamp!.genTime!.toISOString());
        }
    });

    it('distinguishes prohibited algorithms from executed signature checks', async () => {
        const stamped = await signPdf(signed, {
            level: 'B-LTA', tsa: createMockTsaClient(pki), revocationProvider: createMockRevocationProvider(pki),
            signer: createPemSigner({
                certificate: pki.ecSignerCertPem, privateKey: pki.ecSignerKeyPem, certificateChain: [pki.rootCertPem],
            }),
        });
        for (const source of [signed, stamped]) {
            const pdf = Buffer.from(source);
            const sig = extractExistingSignatures(parsePdfDocument(pdf)).at(-1)!;
            const offset = sig.contentsDer.lastIndexOf(encodeOid(OID.SHA256_WITH_RSA));
            expect(offset).toBeGreaterThan(0);
            pdf.write(encodeOid(OID.SHA1_WITH_RSA).toString('hex'), sig.contentsSpan![0] + 1 + offset * 2);
            const report = verifyPdf(pdf, { trustedCertificates: [pki.rootCertPem] });
            expect(report.signatures.at(-1)).toMatchObject({
                valid: false, integrityValid: true, status: 'INDETERMINATE', subIndication: 'CRYPTO_CONSTRAINTS_FAILURE',
            });
            const xml = formatValidationReportXml(report);
            validate(xml);
            checkStatus(xml, report);
            expect(xpath(xml, `count(${signatures}[last()]//*[text()="urn:node-pades:constraint:cryptographic-verification"])`)).toBe('0');
            const index = pdf.indexOf('Hello PAdES!');
            expect(index).toBeGreaterThan(0);
            pdf.write('J', index);
            const modified = verifyPdf(pdf, { trustedCertificates: [pki.rootCertPem] });
            expect(modified.signatures.at(-1)).toMatchObject({
                valid: false, integrityValid: false, status: 'TOTAL_FAILED', subIndication: 'HASH_FAILURE',
            });
            checkStatus(formatValidationReportXml(modified), modified);
            if (source === signed) {
                pdf.write(encodeOid(OID.SHA384_WITH_RSA).toString('hex'), sig.contentsSpan![0] + 1 + offset * 2);
                expect(verifyPdf(pdf, { trustedCertificates: [pki.rootCertPem] }).signatures[0]).toMatchObject({
                    status: 'TOTAL_FAILED', subIndication: 'FORMAT_FAILURE',
                });
            }
        }
    });

    it('reports a mismatched TSA certificate digest without claiming a binding or a crypto check', async () => {
        const pdf = await signPdf(signed, {
            level: 'B-LTA', tsa: createMockTsaClient(pki), revocationProvider: createMockRevocationProvider(pki),
            signer: createPemSigner({
                certificate: pki.ecSignerCertPem, privateKey: pki.ecSignerKeyPem, certificateChain: [pki.rootCertPem],
            }),
        });
        const stamp = extractExistingSignatures(parsePdfDocument(pdf))[2]!;
        const cms = parseCmsSignedData(stamp.contentsDer);
        function alterToken(bytes: Buffer) {
            const offset = stamp.contentsDer.indexOf(bytes);
            expect(offset).toBeGreaterThan(0);
            const changed = Buffer.from(bytes);
            changed[0] = changed[0]! ^ 1;
            const copy = Buffer.from(pdf);
            copy.write(changed.toString('hex'), stamp.contentsSpan![0] + 1 + offset * 2);
            return { changed, report: verifyPdf(copy, { trustedCertificates: [pki.rootCertPem] }) };
        }
        const crypto = alterToken(cms.signerInfo.signatureValue);
        expect(crypto.report.signatures[2]!.subIndication).toBe('SIG_CRYPTO_FAILURE');
        const digestFailure = alterToken(cms.signerInfo.messageDigest!);
        expect(digestFailure.report.signatures[2]!.subIndication).toBe('HASH_FAILURE');
        const { changed, report } = alterToken(cms.signerInfo.essCertIdV2Hashes[0]!.certHash);
        expect(report.signatures[2]!.timestamp?.error).toContain('does not match TSA certificate');
        expect(report.signatures[2]!.essCertIdValid).toBe(false);
        expect(report.signatures[2]!.subIndication).toBe('FORMAT_FAILURE');
        const xml = formatValidationReportXml(report);
        validate(xml);
        const path = `${signatures}[3]`;
        const attr = `${path}//*[local-name()="SigningCertificate"]`;
        expect(xpath(xml, `count(${attr}/*[local-name()="AttributeObject"])`)).toBe('0');
        expect(xpath(xml, `${attr}//*[local-name()="DigestValue"]`)).toBe(changed.toString('base64'));
        expect(xpath(xml, `count(${path}//*[text()="urn:node-pades:constraint:cryptographic-verification"])`)).toBe('0');
    });

    it('identifies the revoked certificate, revocation time and SHA-384 document digest', async () => {
        const pdf = await signPdf(createClassicPdf(), {
            level: 'B-LT', hashAlgorithm: 'sha384', tsa: createMockTsaClient(pki),
            signer: createPemSigner({
                certificate: pki.rsaSignerCertPem, privateKey: pki.rsaSignerKeyPem, certificateChain: [pki.rootCertPem],
            }),
            revocationProvider: {
                async collectValidationData(certs) {
                    return { certs, crls: [pki.revokedRsaCrlDer], ocsps: [] };
                },
            },
        });
        const report = verifyPdf(pdf, { trustedCertificates: [pki.rootCertPem] });
        expect(report.signatures[0]!.subIndication).toBe('REVOKED_NO_POE');
        const xml = formatValidationReportXml(report);
        validate(xml);
        checkStatus(xml, report);
        const rev = '//*[local-name()="RevocationStatusInformation"]';
        expect(xpath(xml, `${rev}/*[local-name()="ValidationObjectId"]/@VOReference`))
            .toBe(xpath(xml, '//*[local-name()="SignerCertificate"]/@VOReference'));
        expect(xpath(xml, `${rev}/*[local-name()="RevocationTime"]`)).toMatch(/^\d{4}-.*Z$/);
        const doc = '//*[local-name()="SignersDocument"]';
        expect(xpath(xml, `${doc}//*[local-name()="DigestMethod"]/@Algorithm`)).toBe('urn:oid:2.16.840.1.101.3.4.2.2');
        expect(xpath(xml, `${doc}//*[local-name()="DigestValue"]`)).toBe(
            createHash('sha384').update(extractSignedBytes(pdf, report.signatures[0]!.byteRange)).digest('base64'),
        );
    });

    it('distinguishes missing trust and modified bytes', () => {
        const modified = Buffer.from(signed);
        const index = modified.indexOf('Hello PAdES!');
        expect(index).toBeGreaterThan(0);
        modified.write('J', index);
        const untrusted = verifyPdf(signed);
        const failed = verifyPdf(modified, { trustedCertificates: [pki.rootCertPem] });
        expect(untrusted.status).toBe('INDETERMINATE');
        expect(failed.status).toBe('TOTAL_FAILED');
        expect(xpath(formatValidationReportXml(failed), '//*[local-name()="SignersDocument"]//*[local-name()="DigestValue"]'))
            .toBe(digest(extractSignedBytes(modified, failed.signatures[0]!.byteRange)));
        for (const result of [untrusted, failed]) {
            const xml = formatValidationReportXml(result);
            validate(xml);
            checkStatus(xml, result);
        }
    });

    it('reports an unsigned document without inventing signer evidence', () => {
        const xml = formatValidationReportXml(verifyPdf(createClassicPdf()));
        validate(xml);
        expect(xpath(xml, `count(${signatures})`)).toBe('1');
        expect(xpath(xml, '//*[local-name()="SubIndication"]')).toBe('urn:etsi:019102:subindication:FORMAT_FAILURE');
        expect(xpath(xml, 'count(//*[local-name()="SignatureIdentifier"])')).toBe('0');
    });

    it('rejects a missing mandatory main indication at the schema layer', () => {
        const xml = formatValidationReportXml(verified).replace(
            '<vr:MainIndication>urn:etsi:019102:mainindication:total-passed</vr:MainIndication>', '',
        );
        validate(xml, 'MainIndication');
    });

    it('rejects a schema-valid but contradictory verdict at the semantic layer', () => {
        const xml = formatValidationReportXml(verified).replace('mainindication:total-passed', 'mainindication:total-failed');
        validate(xml);
        expect(() => checkStatus(xml, verified)).toThrow(/MainIndication mismatch/);
    });
});
