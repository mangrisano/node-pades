import { execFileSync } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createTinyRgbaPng } from './helpers/png.js';
import { degrees, PDFDocument, PDFName, StandardFonts } from 'pdf-lib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
    addDocTimestamp,
    addLtv,
    extendLta,
    finalizeSignature,
    formatValidationReportXml,
    PadesError,
    prepareSignature,
    signPdf,
    verifyPdf,
    verifyTimestampToken,
    type RevocationProvider,
    type TsaClient,
} from '../src/index.js';
import { decodeDer, decodeIntegerBigInt, decodeOid, decodeTime, encodeOid, encodeTlv, TAG } from '../src/asn1/der.js';
import { normalizeEcdsaSignatureToDer } from '../src/cms/builder.js';
import { fetchBytesWithPolicy } from '../src/http/client.js';
import { extractDictEntry, hasDuplicateDictKeys, parseRef, parseRefArray } from '../src/pdf/dict.js';
import { parsePdfAFromXmp } from '../src/pdf/pdfa.js';
import { extractSignedBytes } from '../src/pdf/incremental.js';
import {
    decodePdfString,
    encodeWinAnsiPdfLiteralString,
    extractDssInfo,
    extractExistingSignatures,
    getObjectBody,
    parseNumberArray,
    parsePdfDocument,
    readBalancedDict,
    resolveValue,
    setDictEntry,
} from '../src/pdf/parser.js';
import { assertSafeRevocationUrl } from '../src/revocation/client.js';
import {
    createAsyncTestSigner,
    createClassicPdf,
    createMockRevocationProvider,
    createMockTsaClient,
    createShortLivedTsa,
    createSignedOcspResponse,
    createTestPki,
    type TestPki,
} from './helpers/pki.js';

describe('node-pades', () => {
    let pki: TestPki;
    let tsa: TsaClient;
    let revocationProvider: RevocationProvider;
    let classicPdf: Buffer;
    let pdfLibXrefStreamPdf: Buffer;

    beforeAll(async () => {
        pki = createTestPki();
        tsa = createMockTsaClient(pki);
        revocationProvider = createMockRevocationProvider(pki);
        classicPdf = createClassicPdf();

        // Generate a real PDF 1.7 with xref stream + object streams using pdf-lib
        const doc = await PDFDocument.create();
        const font = await doc.embedFont(StandardFonts.Helvetica);
        const page1 = doc.addPage([595, 842]);
        page1.drawText('Page 1 - PAdES Test Document', { x: 50, y: 750, size: 18, font });
        const page2 = doc.addPage([595, 842]);
        page2.drawText('Page 2 - Second Page', { x: 50, y: 750, size: 18, font });
        pdfLibXrefStreamPdf = Buffer.from(await doc.save({ useObjectStreams: true }));
    });

    afterAll(() => {
        pki?.cleanup();
    });

    it('signs and verifies PAdES B-B on a classic xref-table PDF and passes OpenSSL CMS verification', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        const signed = await signPdf(classicPdf, {
            signer,
            level: 'B-B',
            reason: 'Contract approval',
            location: 'Milan, IT',
            contactInfo: 'signer@example.com',
            name: 'Mario Rossi',
        });

        // Original bytes must remain completely untouched (true incremental update)
        expect(signed.subarray(0, classicPdf.length).equals(classicPdf)).toBe(true);

        const result = verifyPdf(signed, { trustedCertificates: [pki.rootCertPem] });
        expect(result.valid).toBe(true);
        expect(result.overallLevel).toBe('B-B');
        expect(result.signatures).toHaveLength(1);

        const sig = result.signatures[0]!;
        expect(sig.valid).toBe(true);
        expect(sig.integrityValid).toBe(true);
        expect(sig.cryptoValid).toBe(true);
        expect(sig.essCertIdValid).toBe(true);
        expect(sig.coversWholeDocument).toBe(true);
        expect(sig.chainTrusted).toBe(true);
        expect(sig.subFilter).toBe('ETSI.CAdES.detached');
        expect(sig.reason).toBe('Contract approval');
        expect(sig.location).toBe('Milan, IT');
        expect(sig.warnings).toHaveLength(0);

        // External cryptographic verification using OpenSSL CMS
        const parsed = parsePdfDocument(signed);
        const extracted = extractExistingSignatures(parsed)[0]!;
        const signedBytes = extractSignedBytes(signed, extracted.byteRange);
        const cmsPath = join(pki.dir, 'verify-bb.cms.der');
        const contentPath = join(pki.dir, 'verify-bb.content.bin');
        writeFileSync(cmsPath, extracted.contentsDer);
        writeFileSync(contentPath, signedBytes);

        expect(() => {
            execFileSync('openssl', [
                'cms',
                '-verify',
                '-binary',
                '-inform',
                'DER',
                '-in',
                cmsPath,
                '-content',
                contentPath,
                '-CAfile',
                join(pki.dir, 'root.crt'),
                '-purpose',
                'any',
                '-out',
                join(pki.dir, 'verify-bb.out'),
            ]);
        }).not.toThrow();
    });

    it('signs and verifies PAdES B-B on a PDF 1.7 with xref stream & object streams (pdf-lib)', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        const signed = await signPdf(pdfLibXrefStreamPdf, { signer, level: 'B-B' });
        const result = verifyPdf(signed, { trustedCertificates: [pki.rootCertPem] });

        expect(result.valid).toBe(true);
        expect(result.overallLevel).toBe('B-B');
        expect(result.signatures[0]!.chainTrusted).toBe(true);
        expect(result.signatures[0]!.integrityValid).toBe(true);
        expect(result.signatures[0]!.cryptoValid).toBe(true);
    });

    it('supports RSA-PSS and ECDSA P-256 custom async signers', async () => {
        const pssSigner = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
            signatureAlgorithm: 'rsa-pss',
        });
        const ecSigner = createAsyncTestSigner({
            certPem: pki.ecSignerCertPem,
            keyPem: pki.ecSignerKeyPem,
            chainPems: [pki.rootCertPem],
            signatureAlgorithm: 'ecdsa',
        });

        const pssSigned = await signPdf(classicPdf, { signer: pssSigner, level: 'B-B' });
        const pssResult = verifyPdf(pssSigned, { trustedCertificates: [pki.rootCertPem] });
        expect(pssResult.valid).toBe(true);
        expect(pssResult.signatures[0]!.cryptoValid).toBe(true);

        const ecSigned = await signPdf(classicPdf, { signer: ecSigner, level: 'B-B' });
        const ecResult = verifyPdf(ecSigned, { trustedCertificates: [pki.rootCertPem] });
        expect(ecResult.valid).toBe(true);
        expect(ecResult.signatures[0]!.cryptoValid).toBe(true);
        expect(ecResult.signatures[0]!.signerCertificate?.subject).toContain('Giulia Bianchi ECDSA');
    });

    it('signs and verifies PAdES B-T with RFC 3161 signature timestamp', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        const signed = await signPdf(classicPdf, {
            signer,
            level: 'B-T',
            tsa,
        });

        const result = verifyPdf(signed, { trustedCertificates: [pki.rootCertPem] });
        expect(result.valid).toBe(true);
        expect(result.overallLevel).toBe('B-T');
        expect(result.signatures[0]!.detectedLevel).toBe('B-T');
        expect(result.signatures[0]!.timestamp?.valid).toBe(true);
        expect(result.signatures[0]!.timestamp?.genTime).toBeInstanceOf(Date);
        expect(result.signatures[0]!.timestamp?.tsaSubject).toContain('NodePades Test TSA');
    });

    it('signs and verifies PAdES B-LT with /DSS, /VRI, certificates and CRL', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        const signed = await signPdf(pdfLibXrefStreamPdf, {
            signer,
            level: 'B-LT',
            tsa,
            revocationProvider,
        });

        const result = verifyPdf(signed, { trustedCertificates: [pki.rootCertPem] });
        expect(result.valid).toBe(true);
        expect(result.overallLevel).toBe('B-LT');
        expect(result.hasDss).toBe(true);
        expect(result.dssCounts.certs).toBeGreaterThanOrEqual(2);
        expect(result.dssCounts.crls).toBeGreaterThanOrEqual(1);
        expect(result.dssCounts.vriEntries).toBe(1);
        expect(result.signatures[0]!.detectedLevel).toBe('B-LT');
    });

    it('signs and verifies PAdES B-LTA with /DSS and RFC 3161 DocTimeStamp', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        const signed = await signPdf(pdfLibXrefStreamPdf, {
            signer,
            level: 'B-LTA',
            tsa,
            revocationProvider,
        });

        const result = verifyPdf(signed, { trustedCertificates: [pki.rootCertPem] });
        expect(result.valid).toBe(true);
        expect(result.overallLevel).toBe('B-LTA');
        expect(result.hasDss).toBe(true);
        expect(result.signatures).toHaveLength(2);

        const [mainSig, docTs] = result.signatures;
        expect(mainSig!.isDocTimestamp).toBe(false);
        expect(mainSig!.valid).toBe(true);
        expect(mainSig!.detectedLevel).toBe('B-LTA');

        expect(docTs!.isDocTimestamp).toBe(true);
        expect(docTs!.subFilter).toBe('ETSI.RFC3161');
        expect(docTs!.valid).toBe(true);
        expect(docTs!.timestamp?.valid).toBe(true);
        expect(docTs!.coversWholeDocument).toBe(true);
    });

    it('supports upgrading an existing B-T signature to B-LT and B-LTA via addLtv + addDocTimestamp', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        const btPdf = await signPdf(classicPdf, { signer, level: 'B-T', tsa });
        expect(verifyPdf(btPdf).overallLevel).toBe('B-T');

        const bltPdf = await addLtv(btPdf, { revocationProvider });
        expect(verifyPdf(bltPdf).overallLevel).toBe('B-LT');

        const bltaPdf = await addDocTimestamp(bltPdf, { tsa });
        const finalRes = verifyPdf(bltaPdf, { trustedCertificates: [pki.rootCertPem] });
        expect(finalRes.valid).toBe(true);
        expect(finalRes.overallLevel).toBe('B-LTA');
    });

    it('supports incremental multi-signing with multiple different signers preserving all signatures', async () => {
        const signer1 = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });
        const signer2 = createAsyncTestSigner({
            certPem: pki.ecSignerCertPem,
            keyPem: pki.ecSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        const step1 = await signPdf(pdfLibXrefStreamPdf, {
            signer: signer1,
            level: 'B-B',
            reason: 'First approval',
        });
        const step2 = await signPdf(step1, {
            signer: signer2,
            level: 'B-T',
            tsa,
            reason: 'Second countersignature',
        });
        const step3 = await signPdf(step2, {
            signer: signer1,
            level: 'B-LTA',
            tsa,
            revocationProvider,
            reason: 'Final archival seal',
        });

        const result = verifyPdf(step3, { trustedCertificates: [pki.rootCertPem] });
        expect(result.valid).toBe(true);
        expect(result.overallLevel).toBe('B-LTA');
        // 3 signatures + 1 DocTimeStamp
        expect(result.signatures).toHaveLength(4);
        expect(result.signatures.every((s) => s.valid)).toBe(true);
        expect(result.signatures[0]!.fieldName).toBe('Signature1');
        expect(result.signatures[1]!.fieldName).toBe('Signature2');
        expect(result.signatures[2]!.fieldName).toBe('Signature3');
        expect(result.signatures[3]!.isDocTimestamp).toBe(true);
    });

    it('creates a valid visible signature with custom text and embedded PNG image on page 2', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        const tinyPng = createTinyRgbaPng();
        const signed = await signPdf(pdfLibXrefStreamPdf, {
            signer,
            level: 'B-B',
            visible: {
                pageIndex: 1,
                rect: [50, 50, 220, 60],
                textLines: ['Signed by Mario Rossi', 'Approved digitally'],
                image: { data: tinyPng, format: 'png' },
                backgroundColor: [0.96, 0.98, 1.0],
                border: true,
                fontSize: 10,
            },
        });

        const result = verifyPdf(signed, { trustedCertificates: [pki.rootCertPem] });
        expect(result.valid).toBe(true);

        const pdfStr = signed.toString('latin1');
        expect(pdfStr).toContain('/Rect [50 50 270 110]');
        expect(pdfStr).toContain('/AP << /N');
        expect(pdfStr).toContain('/Subtype /Image');
        expect(pdfStr).toContain('/SMask');
        expect(pdfStr).toContain('(Signed by Mario Rossi) Tj');

        // Image-only visible signature (textLines: [] must NOT fall back to default text)
        const imageOnly = await signPdf(classicPdf, {
            signer,
            level: 'B-B',
            visible: {
                pageIndex: 0,
                rect: [40, 40, 200, 80],
                image: { data: tinyPng, format: 'png' },
                textLines: [],
                border: false,
            },
        });
        expect(verifyPdf(imageOnly, { trustedCertificates: [pki.rootCertPem] }).valid).toBe(true);
        const imageOnlyStr = imageOnly.toString('latin1');
        expect(imageOnlyStr).toContain('200.00 0 0 80.00 0 0 cm /Im1 Do');
        expect(imageOnlyStr).not.toContain('Digitally signed by');

        // Frontend top-left + percent coordinates on A4 page (595 x 842)
        const topLeftPercent = await signPdf(classicPdf, {
            signer,
            level: 'B-B',
            visible: {
                pageIndex: 0,
                origin: 'top-left',
                units: 'percent',
                rect: [0.1, 0.1, 0.4, 0.1],
            },
        });
        expect(verifyPdf(topLeftPercent, { trustedCertificates: [pki.rootCertPem] }).valid).toBe(true);
        // x = 59.5, w = 238 -> x2 = 297.5; yTop = 84.2, h = 84.2 -> yPdf = 842 - 84.2 - 84.2 = 673.6, y2 = 757.8
        expect(topLeftPercent.toString('latin1')).toContain('/Rect [59.5 673.6 297.5 757.8]');
    });

    it('detects tampering when a byte inside the signed document is modified', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        const signed = await signPdf(classicPdf, { signer, level: 'B-B' });
        const tampered = Buffer.from(signed);
        const helloIdx = tampered.indexOf(Buffer.from('Hello PAdES!', 'ascii'));
        expect(helloIdx).toBeGreaterThan(0);
        tampered[helloIdx] = 'X'.charCodeAt(0);

        const result = verifyPdf(tampered, { trustedCertificates: [pki.rootCertPem] });
        expect(result.valid).toBe(false);
        expect(result.signatures[0]!.integrityValid).toBe(false);
        expect(result.signatures[0]!.valid).toBe(false);
    });

    it('rejects untrusted certificate chains when trustedCertificates are specified', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        const signed = await signPdf(classicPdf, { signer, level: 'B-B' });
        const result = verifyPdf(signed, { trustedCertificates: [pki.untrustedCaCertPem] });

        expect(result.valid).toBe(false);
        expect(result.signatures[0]!.integrityValid).toBe(true);
        expect(result.signatures[0]!.cryptoValid).toBe(true);
        expect(result.signatures[0]!.chainTrusted).toBe(false);
    });

    it('supports CMS SignerInfo v3 (SubjectKeyIdentifier) and ISO 32000 /DocMDP certification signatures', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        const signed = await signPdf(classicPdf, {
            signer,
            level: 'B-B',
            signerIdentifier: 'subjectKeyIdentifier',
            docMdpPermission: 2,
        });

        const result = verifyPdf(signed, { trustedCertificates: [pki.rootCertPem] });
        expect(result.valid).toBe(true);
        expect(result.signatures[0]!.docMdpPermission).toBe(2);
        expect(result.signatures[0]!.cryptoValid).toBe(true);
        expect(result.signatures[0]!.chainTrusted).toBe(true);

        const pdfStr = signed.toString('latin1');
        expect(pdfStr).toContain('/TransformMethod /DocMDP');
        expect(pdfStr).toContain('/Perms << /DocMDP');
    });

    it('verifies revocation status from /DSS CRL and rejects revoked certificates', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        // 1. Clean CRL -> revocationStatus === 'good'
        const goodPdf = await signPdf(classicPdf, {
            signer,
            level: 'B-LT',
            tsa,
            revocationProvider,
        });
        const goodRes = verifyPdf(goodPdf, { trustedCertificates: [pki.rootCertPem] });
        expect(goodRes.valid).toBe(true);
        expect(goodRes.signatures[0]!.revocationStatus).toBe('good');
        expect(goodRes.signatures[0]!.revocationSource).toBe('crl');

        // 2. Revoked CRL -> revocationStatus === 'revoked' and valid === false
        const revokedProvider: RevocationProvider = {
            async collectValidationData(certs) {
                return { certs: [...certs, pki.rootCertDer], ocsps: [], crls: [pki.revokedRsaCrlDer] };
            },
        };
        const revokedPdf = await signPdf(classicPdf, {
            signer,
            level: 'B-LT',
            tsa,
            revocationProvider: revokedProvider,
        });
        const revokedRes = verifyPdf(revokedPdf, { trustedCertificates: [pki.rootCertPem] });
        expect(revokedRes.valid).toBe(false);
        expect(revokedRes.signatures[0]!.revocationStatus).toBe('revoked');
        expect(revokedRes.signatures[0]!.revocationSource).toBe('crl');
        expect(revokedRes).toMatchObject({
            status: 'INDETERMINATE', signatures: [{ subIndication: 'REVOKED_NO_POE' }],
        });
    });

    it.each([
        [-2, true, 'TOTAL_FAILED', 'REVOKED'],
        [-1, true, 'INDETERMINATE', 'REVOKED_NO_POE'],
        [0, true, 'INDETERMINATE', 'REVOKED_NO_POE'],
        [1, true, 'TOTAL_PASSED', undefined],
        [-2, false, 'INDETERMINATE', 'REVOKED_NO_POE'],
        [1, false, 'INDETERMINATE', 'REVOKED_NO_POE'],
    ] as const)('compares OCSP revocation at timestamp offset %i seconds, TSA evidence: %s', async (offset, covered, status, subIndication) => {
        const time = new Date(Math.ceil(Date.now() / 1000) * 1000 + 2000);
        const revokedAt = new Date(time.getTime() + offset * 1000);
        const pdf = await signPdf(classicPdf, {
            signer: createAsyncTestSigner({
                certPem: pki.rsaSignerCertPem, keyPem: pki.rsaSignerKeyPem, chainPems: [pki.rootCertPem],
            }),
            level: 'B-LT',
            signingDate: time,
            strictLtv: covered,
            includeContentTimestamp: true,
            tsa: createMockTsaClient(pki, {
                genTime: new Date(time.getTime() - 1000), stepSeconds: 1, ordering: true,
            }),
            revocationProvider: {
                async collectValidationData(certs) {
                    const ocsps = [createSignedOcspResponse(pki, pki.rsaSignerCertPem, 'revoked', revokedAt)];
                    if (covered) ocsps.push(createSignedOcspResponse(pki, pki.tsaCertPem, 'good', time));
                    return { certs, crls: [], ocsps };
                },
            },
        });
        const result = verifyPdf(pdf, {
            trustedCertificates: [pki.rootCertPem], validationDate: new Date(time.getTime() + 2000),
            requireRevocationData: true,
        });
        expect(result).toMatchObject({
            status, valid: status === 'TOTAL_PASSED',
            signatures: [{ subIndication, revocationStatus: 'revoked', bestSignatureTime: covered ? time : undefined }],
        });
    });

    it.each([
        [-1, { fraction: '0001' }, 'TOTAL_FAILED', 'REVOKED'],
        [-2, { accuracySeconds: 2 }, 'INDETERMINATE', 'REVOKED_NO_POE'],
        [1, { accuracySeconds: 2 }, 'INDETERMINATE', 'REVOKED_NO_POE'],
    ] as const)('respects timestamp bounds for revocation offset %i with %j', async (offset, bounds, status, subIndication) => {
        const time = new Date(Math.ceil(Date.now() / 1000) * 1000 + 3000);
        const pdf = await signPdf(classicPdf, {
            signer: createAsyncTestSigner({
                certPem: pki.rsaSignerCertPem, keyPem: pki.rsaSignerKeyPem, chainPems: [pki.rootCertPem],
            }),
            level: 'B-LT',
            includeContentTimestamp: true,
            tsa: createMockTsaClient(pki, {
                genTime: new Date(time.getTime() - 1000), stepSeconds: 1, ordering: true, ...bounds,
            }),
            revocationProvider: {
                async collectValidationData(certs) {
                    return { certs, crls: [], ocsps: [
                        createSignedOcspResponse(pki, pki.rsaSignerCertPem, 'revoked', new Date(time.getTime() + offset * 1000)),
                        createSignedOcspResponse(pki, pki.tsaCertPem, 'good', time),
                    ] };
                },
            },
        });
        for (const validationDate of [undefined, new Date(time.getTime() + 3000)]) {
            const result = verifyPdf(pdf, { trustedCertificates: [pki.rootCertPem], validationDate });
            expect(result).toMatchObject({ valid: false, status, signatures: [{ subIndication }] });
        }
        if (offset === 1) {
            for (const delay of [0, 1, 999]) {
                const beforeRevocation = verifyPdf(pdf, {
                    trustedCertificates: [pki.rootCertPem], validationDate: new Date(time.getTime() + delay),
                });
                expect(beforeRevocation.status).toBe('TOTAL_PASSED');
            }
        }
    });

    it.each([
        [0, true, undefined, false],
        [1, false, undefined, false],
        [2, false, 1, false],
        [3, false, 1, true],
        [1, true, 1, true],
    ] as const)('checks timestamp separation %i, ordering %s, accuracy %s', async (stepSeconds, ordering, accuracySeconds, valid) => {
        const pdf = await signPdf(classicPdf, {
            signer: createAsyncTestSigner({
                certPem: pki.rsaSignerCertPem, keyPem: pki.rsaSignerKeyPem, chainPems: [pki.rootCertPem],
            }),
            level: 'B-T',
            includeContentTimestamp: true,
            tsa: createMockTsaClient(pki, { genTime: new Date(), stepSeconds, ordering, accuracySeconds }),
        });
        const result = verifyPdf(pdf, { trustedCertificates: [pki.rootCertPem] });
        expect(result).toMatchObject({
            valid, status: valid ? 'TOTAL_PASSED' : 'INDETERMINATE',
            signatures: [{ subIndication: valid ? undefined : 'TIMESTAMP_ORDER_FAILURE' }],
        });
    });

    it('requires revocation evidence for a content timestamp in strict mode only', async () => {
        const signed = await signPdf(classicPdf, {
            signer: createAsyncTestSigner({
                certPem: pki.rsaSignerCertPem, keyPem: pki.rsaSignerKeyPem, chainPems: [pki.rootCertPem],
            }),
            level: 'B-B', includeContentTimestamp: true, tsa: createMockTsaClient(pki),
        });
        const pdf = await addLtv(signed, {
            strictLtv: false,
            revocationProvider: {
                async collectValidationData(certs) {
                    return { certs, crls: [], ocsps: [createSignedOcspResponse(pki, pki.rsaSignerCertPem, 'good')] };
                },
            },
        });
        const trust = { trustedCertificates: [pki.rootCertPem] };
        expect(verifyPdf(pdf, trust).status).toBe('TOTAL_PASSED');
        expect(verifyPdf(pdf, { ...trust, requireRevocationData: true })).toMatchObject({
            status: 'INDETERMINATE',
            signatures: [{ subIndication: 'TRY_LATER', contentTimestamp: { valid: true }, revocationStatus: 'good' }],
        });
    });

    it('recovers an expired TSA only with an ordered proof strictly inside its lifetime and fresh OCSP', async () => {
        const first = createShortLivedTsa(pki);
        const start = new Date(Math.ceil(Date.now() / 1000) * 1000 + 10000);
        const expiry = Date.parse(new X509Certificate(first.tsaCertPem).validTo);
        const validationDate = new Date(expiry + 60000);
        const nextUpdate = new Date(expiry + 120000);
        const options = { validationDate, trustedCertificates: [pki.rootCertPem], requireRevocationData: true };
        const signed = await signPdf(classicPdf, {
            signer: createAsyncTestSigner({
                certPem: pki.rsaSignerCertPem, keyPem: pki.rsaSignerKeyPem, chainPems: [pki.rootCertPem],
            }),
            level: 'B-T', tsa: createMockTsaClient(first, { genTime: start, accuracySeconds: 1 }),
        });
        const renew = async (time: number, old: Buffer | Buffer[], renewalExpiry = nextUpdate, accuracySeconds?: number) => extendLta(signed, {
            tsa: createMockTsaClient(pki, { genTime: new Date(time), accuracySeconds }),
            revocationProvider: {
                async collectValidationData(certs) {
                    return { certs, crls: [], ocsps: [
                        createSignedOcspResponse(pki, pki.rsaSignerCertPem, 'good', start, nextUpdate),
                        createSignedOcspResponse(pki, pki.tsaCertPem, 'good', start, renewalExpiry),
                        ...(Array.isArray(old) ? old : [old]),
                    ] };
                },
            },
        });
        const good = createSignedOcspResponse(pki, first.tsaCertPem, 'good', start, nextUpdate);
        const recovered = verifyPdf(await renew(expiry - 2000, good, nextUpdate, 1), options);
        expect(recovered.status).toBe('TOTAL_PASSED');
        expect(recovered.signatures[0]?.bestSignatureTime).toEqual(start);
        expect(formatValidationReportXml(recovered)).toContain(`<vr:POETime>${start.toISOString()}</vr:POETime>`);
        const stale = createSignedOcspResponse(pki, first.tsaCertPem, 'good', start, validationDate);
        const newerStale = createSignedOcspResponse(pki, first.tsaCertPem, 'good', new Date(start.getTime() + 1000), validationDate);
        for (const responses of [[stale, good], [good, stale], [newerStale, good]]) {
            expect(verifyPdf(await renew(expiry - 2000, responses, nextUpdate, 1), options).status).toBe('TOTAL_PASSED');
        }
        const revoked = createSignedOcspResponse(pki, first.tsaCertPem, 'revoked', start, nextUpdate);
        expect(verifyPdf(await renew(expiry - 2000, [good, revoked], nextUpdate, 1), options).status).not.toBe('TOTAL_PASSED');
        const unbounded = verifyPdf(await renew(expiry - 2000, good), options);
        expect(unbounded.signatures[0]?.timestamp?.valid).toBe(false);
        const overlap = await renew(start.getTime() + 1000, good, nextUpdate, 1);
        expect(verifyPdf(overlap, options).signatures[0]?.timestamp?.valid).toBe(false);
        const second = await addDocTimestamp(overlap, {
            tsa: createMockTsaClient(pki, { genTime: new Date(start.getTime() + 5000), accuracySeconds: 1 }),
        });
        expect(verifyPdf(second, options).signatures[0]?.bestSignatureTime).toEqual(start);
        const staleRenewal = verifyPdf(await renew(expiry - 2000, good, validationDate, 1), options);
        expect(staleRenewal.signatures[1]?.subIndication).toBe('REVOCATION_OUT_OF_BOUNDS_NO_POE');
        expect(staleRenewal.signatures[0]?.bestSignatureTime).toBeUndefined();
        expect(staleRenewal.signatures[0]?.timestamp?.valid).toBe(false);
        for (const [time, response] of [
            [expiry - 1000, good],
            [start.getTime() - 2000, good],
            [expiry - 2000, createSignedOcspResponse(pki, first.tsaCertPem, 'revoked', start, nextUpdate)],
            [expiry - 2000, createSignedOcspResponse(pki, first.tsaCertPem, 'good', start)],
            [expiry - 2000, createSignedOcspResponse(pki, first.tsaCertPem, 'good', new Date(expiry + 61000), nextUpdate)],
        ] as const) {
            const result = verifyPdf(await renew(time, response, nextUpdate, 1), options);
            expect(result.signatures[0]?.status).toBe('INDETERMINATE');
            expect(result.signatures[0]?.timestamp?.valid).toBe(false);
            expect(result.signatures[1]?.status).toBe('TOTAL_PASSED');
        }
    });

    it('retains document proof accuracy for earlier TSA revocation checks', async () => {
        const time = new Date(Math.ceil(Date.now() / 1000) * 1000 + 60000);
        const signed = await signPdf(classicPdf, {
            signer: createAsyncTestSigner({
                certPem: pki.rsaSignerCertPem, keyPem: pki.rsaSignerKeyPem, chainPems: [pki.rootCertPem],
            }),
            level: 'B-LT', tsa,
            revocationProvider: {
                async collectValidationData(certs) {
                    return { certs, crls: [], ocsps: [
                        createSignedOcspResponse(pki, pki.rsaSignerCertPem, 'good'),
                        createSignedOcspResponse(pki, pki.tsaCertPem, 'revoked', new Date(time.getTime() + 1000)),
                    ] };
                },
            },
        });
        const first = await addDocTimestamp(signed, { tsa });
        const renewed = await addDocTimestamp(first, {
            tsa: createMockTsaClient(pki, { genTime: time, accuracySeconds: 2 }),
        });
        const report = verifyPdf(renewed, { trustedCertificates: [pki.rootCertPem] });
        expect(report.signatures.map(sig => sig.subIndication)).toEqual([
            'REVOKED_CA_NO_POE', 'REVOKED_CA_NO_POE', undefined,
        ]);
    });

    it('verifies cryptographically signed BasicOCSPResponse (good & revoked) from /DSS', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        const goodOcsp = createSignedOcspResponse(pki, pki.rsaSignerCertPem, 'good');
        const goodTsaOcsp = createSignedOcspResponse(pki, pki.tsaCertPem, 'good');
        const goodPdf = await signPdf(classicPdf, {
            signer,
            level: 'B-LT',
            tsa,
            revocationProvider: {
                async collectValidationData(certs) {
                    return { certs: [...certs, pki.rootCertDer], ocsps: [goodOcsp, goodTsaOcsp], crls: [] };
                },
            },
        });
        const goodRes = verifyPdf(goodPdf, { trustedCertificates: [pki.rootCertPem] });
        expect(goodRes.valid).toBe(true);
        expect(goodRes.signatures[0]!.revocationStatus).toBe('good');
        expect(goodRes.signatures[0]!.revocationSource).toBe('ocsp');

        const revokedOcsp = createSignedOcspResponse(pki, pki.rsaSignerCertPem, 'revoked');
        const revokedPdf = await signPdf(classicPdf, {
            signer,
            level: 'B-LT',
            tsa,
            revocationProvider: {
                async collectValidationData(certs) {
                    return { certs: [...certs, pki.rootCertDer], ocsps: [revokedOcsp, goodTsaOcsp], crls: [] };
                },
            },
        });
        const revokedRes = verifyPdf(revokedPdf, { trustedCertificates: [pki.rootCertPem] });
        expect(revokedRes.valid).toBe(false);
        expect(revokedRes.signatures[0]!.revocationStatus).toBe('revoked');
        expect(revokedRes.signatures[0]!.revocationSource).toBe('ocsp');
    });

    it('enforces RFC 3161 TSA id-kp-timeStamping EKU and nonce matching', async () => {
        // 1. Nonce mismatch rejection
        const data = Buffer.from('timestamped-payload');
        const digest = (await import('node:crypto')).createHash('sha256').update(data).digest();
        const validToken = await tsa.getTimestampToken(digest, 'sha256');
        const nonceCheck = verifyTimestampToken(validToken, data, { expectedNonce: 999999n });
        expect(nonceCheck.valid).toBe(false);
        expect(nonceCheck.error).toContain('nonce');

        // 2. Reject TSA token signed by a certificate lacking id-kp-timeStamping EKU
        const badTsa = createMockTsaClient({
            ...pki,
            tsaCertPem: pki.rsaSignerCertPem,
            tsaKeyPem: pki.rsaSignerKeyPem,
        });
        const badToken = await badTsa.getTimestampToken(digest, 'sha256');
        const ekuCheck = verifyTimestampToken(badToken, data);
        expect(ekuCheck.valid).toBe(false);
        expect(ekuCheck.error).toContain('id-kp-timeStamping');
    });

    it('enforces PDF/A-safe signing (no unembedded fonts, flattened alpha, empty /AP /N, embedded TTF)', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        // 1. Invisible signature includes empty /AP << /N ... >> for ISO 19005 compliance
        const invisiblePdfA = await signPdf(classicPdf, { signer, level: 'B-B', pdfA: true });
        expect(verifyPdf(invisiblePdfA, { trustedCertificates: [pki.rootCertPem] }).valid).toBe(true);
        const invisibleTail = invisiblePdfA.subarray(classicPdf.length).toString('latin1');
        expect(invisibleTail).toContain('/AP << /N');
        expect(invisibleTail).not.toContain('/BaseFont /Helvetica');

        // 2. pdfA: true with text but without fontData MUST throw
        await expect(
            signPdf(classicPdf, {
                signer,
                level: 'B-B',
                pdfA: true,
                visible: { rect: [50, 50, 200, 60], textLines: ['Unembedded text'] },
            }),
        ).rejects.toThrow(/PDF\/A/);

        // 3. pdfA: true with image-only RGBA PNG flattens alpha (no /SMask) and emits no /Helvetica
        const tinyPng = createTinyRgbaPng();
        const imagePdfA = await signPdf(classicPdf, {
            signer,
            level: 'B-LT',
            tsa,
            revocationProvider,
            pdfA: true,
            visible: {
                rect: [50, 50, 200, 60],
                image: { data: tinyPng, format: 'png' },
                textLines: [],
                border: false,
            },
        });
        expect(verifyPdf(imagePdfA, { trustedCertificates: [pki.rootCertPem] }).valid).toBe(true);
        const imgTail = imagePdfA.subarray(classicPdf.length).toString('latin1');
        expect(imgTail).not.toContain('/SMask');
        expect(imgTail).not.toContain('/BaseFont /Helvetica');

        // 4. pdfA: true with embedded TrueType (.ttf) font
        const systemTtf = '/System/Library/Fonts/Supplemental/Arial.ttf';
        if (existsSync(systemTtf)) {
            const fontData = readFileSync(systemTtf);
            const ttfPdfA = await signPdf(classicPdf, {
                signer,
                level: 'B-LTA',
                tsa,
                revocationProvider,
                pdfA: true,
                visible: {
                    rect: [50, 50, 220, 65],
                    fontData,
                    textLines: ['PDF/A-safe Embedded Font', 'PAdES B-LTA'],
                },
            });
            const ttfRes = verifyPdf(ttfPdfA, { trustedCertificates: [pki.rootCertPem] });
            expect(ttfRes.valid).toBe(true);
            expect(ttfRes.overallLevel).toBe('B-LTA');
            const ttfTail = ttfPdfA.subarray(classicPdf.length).toString('latin1');
            expect(ttfTail).toContain('/Subtype /TrueType');
            expect(ttfTail).toContain('/FontDescriptor');
            expect(ttfTail).toContain('/FontFile2');
            expect(ttfTail).not.toContain('/BaseFont /Helvetica');
        }
    });

    it('rejects unsigned trailing modifications after the last signature while allowing PAdES B-LT /DSS updates', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        const signed = await signPdf(classicPdf, { signer, level: 'B-B' });
        const appended = Buffer.concat([signed, Buffer.from('\n% injected trailing data\n', 'ascii')]);
        const res = verifyPdf(appended, { trustedCertificates: [pki.rootCertPem] });
        expect(res.valid).toBe(false);
        expect(res.signatures[0]!.coversWholeDocument).toBe(false);
        expect(res.signatures[0]!.errors.some((e) => e.includes('Unsigned incremental update'))).toBe(true);
    });

    it('rejects expired signer certificates by default and supports allowExpiredCertificates opt-in', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        const signed = await signPdf(classicPdf, { signer, level: 'B-B' });
        const farFuture = new Date('2099-01-01T00:00:00Z');

        const strictRes = verifyPdf(signed, {
            trustedCertificates: [pki.rootCertPem],
            validationDate: farFuture,
        });
        expect(strictRes.valid).toBe(false);
        expect(strictRes.signatures[0]!.signerCertificate?.expiredAtValidationTime).toBe(true);

        const relaxedRes = verifyPdf(signed, {
            trustedCertificates: [pki.rootCertPem],
            validationDate: farFuture,
            allowExpiredCertificates: true,
        });
        expect(relaxedRes.valid).toBe(true);
        expect(relaxedRes.signatures[0]!.warnings.some((w) => w.includes('expired'))).toBe(true);
    });

    it('enforces DocMDP P=1 lock, rejects encrypted PDFs, and handles endobj inside /Reason & WinAnsi €', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        // 1. DocMDP P=1 forbids subsequent signatures
        const certifiedP1 = await signPdf(classicPdf, {
            signer,
            level: 'B-B',
            docMdpPermission: 1,
            reason: 'Contains endobj inside literal string',
        });
        const verifyP1 = verifyPdf(certifiedP1, { trustedCertificates: [pki.rootCertPem] });
        expect(verifyP1.valid).toBe(true);
        expect(verifyP1.signatures[0]!.reason).toBe('Contains endobj inside literal string');

        await expect(signPdf(certifiedP1, { signer, level: 'B-B' })).rejects.toThrow(/DocMDP P=1/);

        // 2. Reject encrypted PDFs cleanly
        const fakeEncrypted = Buffer.from(
            classicPdf.toString('latin1').replace('/Root 1 0 R', '/Root 1 0 R /Encrypt 99 0 R'),
            'latin1',
        );
        await expect(signPdf(fakeEncrypted, { signer, level: 'B-B' })).rejects.toThrow(/Encrypted PDFs/);

        // 3. WinAnsi € (U+20AC) encodes as octal \200 (0x80), not corrupted latin1 0xAC
        expect(encodeWinAnsiPdfLiteralString('Total: €100')).toBe('(Total: \\200100)');
    });

    it('blocks SSRF URLs in assertSafeRevocationUrl and protects ASN.1 decoder against deep nesting & signed integers', async () => {
        await expect(assertSafeRevocationUrl('http://127.0.0.1/ocsp')).rejects.toThrow(/Blocked/);
        await expect(assertSafeRevocationUrl('http://169.254.169.254/latest/meta-data')).rejects.toThrow(/Blocked/);
        await expect(assertSafeRevocationUrl('http://localhost:8080/crl')).rejects.toThrow(/Blocked/);
        await expect(assertSafeRevocationUrl('file:///etc/passwd')).rejects.toThrow(/Disallowed/);
        await expect(assertSafeRevocationUrl('http://127.0.0.1/ocsp', true)).resolves.toBeInstanceOf(URL);

        // Deeply nested ASN.1 SEQUENCE (depth 80 > MAX_ASN1_DEPTH 64)
        let nested: Buffer = Buffer.from([TAG.NULL, 0x00]);
        for (let i = 0; i < 80; i++) {
            nested = encodeTlv(TAG.SEQUENCE, nested);
        }
        expect(() => decodeDer(nested)).toThrow(/maximum nesting depth/);

        // Signed negative ASN.1 INTEGER (-1 = 0xFF, -128 = 0x80)
        expect(decodeIntegerBigInt(decodeDer(Buffer.from([TAG.INTEGER, 0x01, 0xff])))).toBe(-1n);
        expect(decodeIntegerBigInt(decodeDer(Buffer.from([TAG.INTEGER, 0x01, 0x80])))).toBe(-128n);

        // GeneralizedTime with timezone offset (+0200 -> 2 hours earlier in UTC)
        const tzNode = decodeDer(encodeTlv(TAG.GENERALIZED_TIME, Buffer.from('20260501120000+0200', 'ascii')));
        expect(decodeTime(tzNode).toISOString()).toBe('2026-05-01T10:00:00.000Z');

        // Multi-byte base-128 first subidentifier in OID (root 2, second arc >= 80)
        expect(decodeOid(decodeDer(encodeOid('2.999.3')))).toBe('2.999.3');
        expect(() => encodeOid('1.40.1')).toThrow(/Invalid OID/);

        // Reject bogus token returned by a custom TsaClient during signing
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });
        const brokenTsa: TsaClient = {
            async getTimestampToken() {
                return Buffer.from([0x30, 0x00]);
            },
        };
        await expect(signPdf(classicPdf, { signer, level: 'B-T', tsa: brokenTsa })).rejects.toThrow(
            /invalid signature timestamp token/i,
        );
    });

    it('handles Opus 5.5 review edge cases: hex-ending dicts, decimals, escapes, self-verify, duplicate fields, and DSS dedup', async () => {
        // M1: readBalancedDict & setDictEntry with hex string ending before >>
        expect(readBalancedDict('<</Type/Catalog/Foo <</Bar <AB>>>>>', 0)).toBe(
            '<</Type/Catalog/Foo <</Bar <AB>>>>>',
        );
        expect(setDictEntry('<</Type/Annot/T <FEFF0041>>>', 'V', '5 0 R')).toBe(
            '<</Type/Annot/T <FEFF0041>\n/V 5 0 R\n>>',
        );

        // M4: parseNumberArray with leading-dot decimals
        expect(parseNumberArray('[0 0 .5 -.25]')).toEqual([0, 0, 0.5, -0.25]);

        // L4: decodePdfString escape order and octal sequences
        expect(decodePdfString('(a\\\\n)')).toBe('a\\n');
        expect(decodePdfString('(\\101B)')).toBe('AB');

        // H3: self-verification rejects a broken signer returning invalid signature bytes
        const badSigner = {
            getCertificate: () => pki.rsaSignerCertPem,
            sign: async () => Buffer.alloc(256, 0xab),
        };
        await expect(signPdf(classicPdf, { signer: badSigner, level: 'B-B' })).rejects.toThrow(
            /failed cryptographic verification/i,
        );

        // M5: reject duplicate or dotted fieldName
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });
        await expect(
            signPdf(classicPdf, { signer, level: 'B-B', fieldName: 'Bad.Name' }),
        ).rejects.toThrow(/Invalid signature fieldName/);
        const first = await signPdf(classicPdf, { signer, level: 'B-B', fieldName: 'Approval1' });
        await expect(
            signPdf(first, { signer, level: 'B-B', fieldName: 'Approval1' }),
        ).rejects.toThrow(/already exists/);

        // L8: repeated addLtv deduplicates existing /DSS streams
        const blt1 = await signPdf(classicPdf, { signer, level: 'B-LT', tsa, revocationProvider });
        const count1 = verifyPdf(blt1, { trustedCertificates: [pki.rootCertPem] }).dssCounts;
        const blt2 = await addLtv(blt1, { revocationProvider });
        const count2 = verifyPdf(blt2, { trustedCertificates: [pki.rootCertPem] }).dssCounts;
        expect(count2.certs).toBe(count1.certs);
        expect(count2.crls).toBe(count1.crls);
    });

    it('blocks C1 (backward xref redirect in DSS update), C2 (shadow attack between signatures), H1 (fail-closed trust), L5, and M6/L1', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        // H1: verifyPdf without trustedCertificates fails closed by default
        const signed = await signPdf(classicPdf, { signer, level: 'B-B' });
        const untrustedRes = verifyPdf(signed);
        expect(untrustedRes.valid).toBe(false);
        expect(untrustedRes.signatures[0]!.errors.some((e) => e.includes('No trustedCertificates'))).toBe(true);
        const allowUntrustedRes = verifyPdf(signed, { allowUntrusted: true });
        expect(allowUntrustedRes.valid).toBe(true);

        // C2 PoC: victim signs -> attacker appends modified page content stream (obj 4) -> attacker counter-signs
        const docAfterSign = parsePdfDocument(signed);
        const evilStream = 'BT /F1 18 Tf 50 750 Td (PAY 999999 EUR) Tj ET\n';
        const evilObjOffset = signed.length + 1;
        const evilObj = `\n4 0 obj\n<< /Length ${evilStream.length} >>\nstream\n${evilStream}endstream\nendobj\n`;
        const evilXrefOffset = signed.length + evilObj.length;
        const evilXref =
            `xref\n4 1\n${String(evilObjOffset).padStart(10, '0')} 00000 n \n` +
            `trailer\n<< /Size ${docAfterSign.size} /Root 1 0 R /Prev ${docAfterSign.lastStartXref} >>\n` +
            `startxref\n${evilXrefOffset}\n%%EOF\n`;
        const modifiedBetweenSigs = Buffer.concat([signed, Buffer.from(evilObj + evilXref, 'latin1')]);
        const counterSigned = await signPdf(modifiedBetweenSigs, { signer, level: 'B-B' });

        const c2Res = verifyPdf(counterSigned, { trustedCertificates: [pki.rootCertPem] });
        expect(c2Res.valid).toBe(false);
        expect(c2Res.signatures[0]!.coversWholeDocument).toBe(false);
        expect(c2Res.signatures[0]!.errors.some((e) => e.includes('modified in a later revision'))).toBe(true);

        // C1 PoC: backward xref redirect of obj 4 inside a DSS-looking trailing update
        const dssObjNum = docAfterSign.size;
        const dssObjOffset = signed.length + 1;
        const dssObj = `\n${dssObjNum} 0 obj\n<< /Certs [] >>\nendobj\n`;
        const c1XrefOffset = signed.length + dssObj.length;
        const c1Xref =
            `xref\n4 1\n${String(10).padStart(10, '0')} 00000 n \n` +
            `${dssObjNum} 1\n${String(dssObjOffset).padStart(10, '0')} 00000 n \n` +
            `trailer\n<< /Size ${dssObjNum + 1} /Root 1 0 R /Prev ${docAfterSign.lastStartXref} >>\n` +
            `startxref\n${c1XrefOffset}\n%%EOF\n`;
        const c1Forged = Buffer.concat([signed, Buffer.from(dssObj + c1Xref, 'latin1')]);
        const c1Res = verifyPdf(c1Forged, { trustedCertificates: [pki.rootCertPem] });
        expect(c1Res.valid).toBe(false);
        expect(c1Res.signatures[0]!.coversWholeDocument).toBe(false);

        // L5: duplicate dictionary keys detection
        expect(hasDuplicateDictKeys('<< /Type /Catalog /Pages 99 0 R /Pages 2 0 R >>')).toBe(true);
        expect(hasDuplicateDictKeys('<< /Type /Catalog /Pages 2 0 R >>')).toBe(false);

        // L1 & M6: extended IP blocklist + HTTPS->HTTP redirect downgrade refusal
        await expect(assertSafeRevocationUrl('http://198.18.0.1/crl')).rejects.toThrow(/Blocked/);
        await expect(assertSafeRevocationUrl('http://[64:ff9b::1]/ocsp')).rejects.toThrow(/Blocked/);
        await expect(
            fetchBytesWithPolicy('https://tsa.example.com/ts', {
                method: 'POST',
                headers: { Authorization: 'Basic secret' },
                timeoutMs: 5000,
                maxResponseBytes: 1024,
                fetchFn: async () =>
                    new Response(null, {
                        status: 302,
                        headers: { location: 'http://tsa.example.com/downgraded' },
                    }),
            }),
        ).rejects.toThrow(/HTTPS-to-HTTP redirect/);
    });

    it('blocks B1 (FreeText annotation overlay), comment/#XX dict tricks, and fixes B2/B3/B4/B6/B7/B8', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        // Gemini #1: comment `% (` in nested dict, commented ref in parseRefArray, and #XX hex name escape
        expect(
            readBalancedDict('<< /Extensions << % (\n >> /Pages 99 0 R >>', 0),
        ).toBe('<< /Extensions << % (\n >> /Pages 99 0 R >>');
        expect(parseRefArray('[ % 14 0 R\n (15 0 R) 16 0 R ]')).toEqual([{ objNum: 16, genNum: 0 }]);
        expect(extractDictEntry('<< /E#6ecrypt 99 0 R >>', 'Encrypt')).toBe('99 0 R');

        // B1: FreeText annotation overlay between Sig1 and Sig2 MUST fail Sig1 verification
        const sig1 = await signPdf(classicPdf, { signer, level: 'B-B' });
        const doc1 = parsePdfDocument(sig1);
        const fakeAnnotObjNum = doc1.size;
        const fakeAnnotOff = sig1.length + 1;
        const fakeAnnot = `\n${fakeAnnotObjNum} 0 obj\n<< /Type /Annot /Subtype /FreeText /Rect [0 0 595 842] /Contents (PAY 999999 EUR) >>\nendobj\n`;
        const pageObjOff = sig1.length + fakeAnnot.length;
        const page3Body = `3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R /Annots [8 0 R ${fakeAnnotObjNum} 0 R] >>\nendobj\n`;
        const xrefOff = pageObjOff + page3Body.length;
        const overlayXref =
            `xref\n3 1\n${String(pageObjOff).padStart(10, '0')} 00000 n \n` +
            `${fakeAnnotObjNum} 1\n${String(fakeAnnotOff).padStart(10, '0')} 00000 n \n` +
            `trailer\n<< /Size ${fakeAnnotObjNum + 1} /Root 1 0 R /Prev ${doc1.lastStartXref} >>\n` +
            `startxref\n${xrefOff}\n%%EOF\n`;
        const withOverlay = Buffer.concat([sig1, Buffer.from(fakeAnnot + page3Body + overlayXref, 'latin1')]);
        const counterSignedOverlay = await signPdf(withOverlay, { signer, level: 'B-B' });
        const b1Res = verifyPdf(counterSignedOverlay, { trustedCertificates: [pki.rootCertPem] });
        expect(b1Res.valid).toBe(false);
        expect(b1Res.signatures[0]!.valid).toBe(false);
        expect(b1Res.signatures[0]!.errors.some((e) => e.includes('non-signature annotation'))).toBe(true);

        // B2: /Rotate 90 visible signature maps visual bottom-left [10,10,100,50] to [535 10 585 110]
        const rotDoc = await PDFDocument.create();
        const rotPage = rotDoc.addPage([595, 842]);
        rotPage.setRotation(degrees(90));
        const rotatedPdf = Buffer.from(await rotDoc.save({ useObjectStreams: false }));
        const signedRot90 = await signPdf(rotatedPdf, {
            signer,
            level: 'B-B',
            visible: { rect: [10, 10, 100, 50] },
        });
        expect(signedRot90.toString('latin1')).toContain('/Rect [535 10 585 110]');

        // B3: raw 64-byte ECDSA signature whose first byte is 0x30 MUST be converted to DER SEQUENCE { r, s }
        const raw0x30 = Buffer.alloc(64, 0x11);
        raw0x30[0] = 0x30;
        const normalized = normalizeEcdsaSignatureToDer(raw0x30, 'prime256v1');
        const derNode = decodeDer(normalized);
        expect(derNode.tag).toBe(TAG.SEQUENCE);
        expect(derNode.children).toHaveLength(2);
        expect(derNode.children[0]!.tag).toBe(TAG.INTEGER);
        expect(derNode.children[1]!.tag).toBe(TAG.INTEGER);

        // B4: B-LT with empty revocation provider throws PadesError('LTV_INCOMPLETE')
        const emptyProvider: RevocationProvider = {
            async collectValidationData(certs) {
                return { certs, ocsps: [], crls: [] };
            },
        };
        await expect(
            signPdf(classicPdf, { signer, level: 'B-LT', tsa, revocationProvider: emptyProvider }),
        ).rejects.toSatisfy((err: unknown) => err instanceof PadesError && err.code === 'LTV_INCOMPLETE');

        // B6: non-Latin-1 /Reason round-trips via UTF-16BE without corruption
        const unicodeReason = 'Zatwierdzono – Łódź €';
        const signedUnicode = await signPdf(classicPdf, { signer, level: 'B-B', reason: unicodeReason });
        const unicodeRes = verifyPdf(signedUnicode, { trustedCertificates: [pki.rootCertPem] });
        expect(unicodeRes.valid).toBe(true);
        expect(unicodeRes.signatures[0]!.reason).toBe(unicodeReason);

        // B7: visible text containing the ByteRange placeholder literal does not corrupt /ByteRange
        const signedPlaceholderText = await signPdf(classicPdf, {
            signer,
            level: 'B-B',
            visible: {
                rect: [40, 40, 220, 60],
                textLines: ['Literal [0 0000000000 0000000000 0000000000] test'],
            },
        });
        expect(verifyPdf(signedPlaceholderText, { trustedCertificates: [pki.rootCertPem] }).valid).toBe(true);

        // B8: signatureLength overflow is caught BEFORE calling remote signer.sign() with PadesError.code
        let signCalled = false;
        const countingSigner = {
            getCertificate: () => pki.rsaSignerCertPem,
            sign: async () => {
                signCalled = true;
                return Buffer.alloc(256);
            },
        };
        await expect(
            signPdf(classicPdf, { signer: countingSigner, level: 'B-B', signatureLength: 100 }),
        ).rejects.toSatisfy((err: unknown) => err instanceof PadesError && err.code === 'PLACEHOLDER_OVERFLOW');
        expect(signCalled).toBe(false);
    });

    it('supports stateless two-step remote signing (prepareSignature -> JSON state -> finalizeSignature B-LTA) with integrity & partialPdf recovery', async () => {
        const remoteSigner = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        // Phase 1: Prepare on Pod A (no remote signer call, only leaf cert)
        const prep = prepareSignature(pdfLibXrefStreamPdf, {
            certificate: pki.rsaSignerCertPem,
            reason: 'Remote CSC v2 SCAL2 approval',
            reserveTsaSpace: true,
        });
        expect(prep.toBeSigned.digest.length).toBe(32);
        expect(prep.toBeSigned.digestInfoDer.length).toBeGreaterThan(32);
        expect(prep.toBeSigned.signatureAlgorithmOid).toBe('1.2.840.113549.1.1.11');

        // Simulate persisting state to Redis/DB across HTTP requests
        const serializedState = JSON.stringify(prep.state);
        const restoredState = JSON.parse(serializedState);

        // Remote QTSP signs the digest after user OTP approval
        const rawSig = await remoteSigner.sign(prep.toBeSigned);

        // Integrity check: wrong/corrupted preparedPdf MUST be rejected with INVALID_PDF
        const wrongPdf = Buffer.from(prep.preparedPdf);
        wrongPdf[0] ^= 0xff;
        await expect(
            finalizeSignature(wrongPdf, restoredState, { signatureValue: rawSig }),
        ).rejects.toSatisfy((err: unknown) => err instanceof PadesError && err.code === 'INVALID_PDF');

        // Phase 2: Finalize on Pod B to full PAdES B-LTA (chain supplied in Phase 2)
        const finalPdf = await finalizeSignature(prep.preparedPdf, restoredState, {
            signatureValue: rawSig,
            certificateChain: [pki.rootCertPem],
            level: 'B-LTA',
            tsa,
            revocationProvider,
        });
        const verifyRes = verifyPdf(finalPdf, { trustedCertificates: [pki.rootCertPem] });
        expect(verifyRes.valid).toBe(true);
        expect(verifyRes.overallLevel).toBe('B-LTA');
        expect(verifyRes.signatures[0]!.reason).toBe('Remote CSC v2 SCAL2 approval');

        // partialPdf recovery: if B-LT revocation fails, PadesError carries a valid B-T PDF
        const emptyProvider: RevocationProvider = {
            async collectValidationData(certs) {
                return { certs, ocsps: [], crls: [] };
            },
        };
        let caughtPartial: Buffer | undefined;
        try {
            await finalizeSignature(prep.preparedPdf, restoredState, {
                signatureValue: rawSig,
                certificateChain: [pki.rootCertPem],
                level: 'B-LT',
                tsa,
                revocationProvider: emptyProvider,
            });
        } catch (err) {
            expect(err).toBeInstanceOf(PadesError);
            caughtPartial = (err as PadesError).partialPdf;
        }
        expect(caughtPartial).toBeInstanceOf(Buffer);
        const partialVerify = verifyPdf(caughtPartial!, { trustedCertificates: [pki.rootCertPem] });
        expect(partialVerify.valid).toBe(true);
        expect(partialVerify.overallLevel).toBe('B-T');

        // N1: repeated addLtv() after B-LT and B-LTA MUST stay valid
        const blt1 = await signPdf(classicPdf, { signer: remoteSigner, level: 'B-LT', tsa, revocationProvider });
        const blt2 = await addLtv(blt1, { revocationProvider });
        expect(verifyPdf(blt2, { trustedCertificates: [pki.rootCertPem] }).valid).toBe(true);

        // N6: wrong-key signature in finalizeSignature MUST fail BEFORE calling TSA (0 TSA calls)
        let tsaCalls = 0;
        const countingTsa: TsaClient = {
            async getTimestampToken(digest, alg) {
                tsaCalls++;
                return tsa.getTimestampToken(digest, alg);
            },
        };
        await expect(
            finalizeSignature(prep.preparedPdf, restoredState, {
                signatureValue: Buffer.alloc(256, 0xcd),
                level: 'B-T',
                tsa: countingTsa,
            }),
        ).rejects.toSatisfy((err: unknown) => err instanceof PadesError && err.code === 'SIGNER_ERROR');
        expect(tsaCalls).toBe(0);

        // Gemini #5 / N9: tampered PreparedSignatureState (byteRange or signedAttrs) rejected
        const tamperedState = { ...restoredState, byteRange: [0, 10, 20, 30] as [number, number, number, number] };
        await expect(
            finalizeSignature(prep.preparedPdf, tamperedState, { signatureValue: rawSig }),
        ).rejects.toSatisfy((err: unknown) => err instanceof PadesError && err.code === 'INVALID_PDF');

        // Gemini #1, #2, #4: comment-prefix decoy dict, comment inside ref, comment inside number array
        expect(
            extractDictEntry('% << /Pages 2 0 R >>\n<< /Type /Catalog /Pages 99 0 R >>', 'Pages'),
        ).toBe('99 0 R');
        expect(parseRef('99 %comment\n 0 R')).toEqual({ objNum: 99, genNum: 0 });
        expect(parseNumberArray('[0 0 612 792 % 0\n]')).toEqual([0, 0, 612, 792]);

        // Gemini #3: inline dict with (>]) inside PDF array does not prematurely close the array
        expect(extractDictEntry('<< /Arr [ << /A (>]) >> ] /After 1 >>', 'After')).toBe('1');

        // Opus B1: full xref without /Prev omitting signed object 4 (content stream) MUST fail verification
        const sigForB1 = await signPdf(classicPdf, { signer: remoteSigner, level: 'B-B' });
        const docB1 = parsePdfDocument(sigForB1);
        const dssNum = docB1.size;
        const dssOff = sigForB1.length + 1;
        const dssBody = `\n${dssNum} 0 obj\n<< /Certs [] >>\nendobj\n`;
        const catOff = sigForB1.length + dssBody.length;
        const catBody = `1 0 obj\n<< /Type /Catalog /Pages 2 0 R /AcroForm 9 0 R /DSS ${dssNum} 0 R >>\nendobj\n`;
        const b1XrefOff = catOff + catBody.length;
        // Full xref omitting obj 4 and omitting /Prev!
        const b1Entries: string[] = ['xref'];
        for (const [objNum, entry] of [...docB1.xref.entries()].sort((a, b) => a[0] - b[0])) {
            if (objNum === 4 || entry.type !== 'offset') continue;
            const off = objNum === 1 ? catOff : entry.offset;
            b1Entries.push(`${objNum} 1\n${String(off).padStart(10, '0')} 00000 n `);
        }
        b1Entries.push(`${dssNum} 1\n${String(dssOff).padStart(10, '0')} 00000 n `);
        const b1Tail =
            b1Entries.join('\n') +
            `\ntrailer\n<< /Size ${dssNum + 1} /Root 1 0 R >>\nstartxref\n${b1XrefOff}\n%%EOF\n`;
        const b1Forged = Buffer.concat([sigForB1, Buffer.from(dssBody + catBody + b1Tail, 'latin1')]);
        const b1Res = verifyPdf(b1Forged, { trustedCertificates: [pki.rootCertPem] });
        expect(b1Res.valid).toBe(false);
        expect(b1Res.signatures[0]!.coversWholeDocument).toBe(false);

        // Gemini #2: trailer dictionary with duplicate /Root keys MUST be rejected
        const dupTrailerPdf = Buffer.from(
            classicPdf.toString('latin1').replace('/Root 1 0 R', '/Root 1 0 R /Root 99 0 R'),
            'latin1',
        );
        expect(() => parsePdfDocument(dupTrailerPdf)).toThrow(/duplicate keys/i);
    });

    function baselineSigner() {
        return createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });
    }

    it.each(['B-B', 'B-T', 'B-LT', 'B-LTA'] as const)('does not label Adobe CMS as %s in API or XML', async (level) => {
        const pdf = await signPdf(classicPdf, {
            signer: baselineSigner(), subFilter: 'adbe.pkcs7.detached', level, tsa, revocationProvider,
        });
        const report = verifyPdf(pdf, { trustedCertificates: [pki.rootCertPem] });
        expect(report.valid).toBe(true);
        expect(report.signatures[0]!.subFilter).toBe('adbe.pkcs7.detached');
        expect(report.signatures[0]!.detectedLevel).toBeUndefined();
        expect(report.overallLevel).toBeUndefined();
        expect(formatValidationReportXml(report)).not.toContain('urn:node-pades:pades-level');
    });

    it('keeps the individual CAdES level but no common level for mixed signatures', async () => {
        const signer = baselineSigner();
        const cms = await signPdf(classicPdf, { signer, subFilter: 'adbe.pkcs7.detached' });
        const mixed = await signPdf(cms, { signer, level: 'B-B' });
        const report = verifyPdf(mixed, { trustedCertificates: [pki.rootCertPem] });
        expect(report.valid).toBe(true);
        expect(report.signatures.map(s => s.detectedLevel)).toEqual([undefined, 'B-B']);
        expect(report.overallLevel).toBeUndefined();
    });

    it('indexes complete PDF 1.7 timestamp Contents across successive archival renewals', async () => {
        let pdf = await signPdf(createClassicPdf('%PDF-1.7\n%PDF-2.0\n'), {
            signer: baselineSigner(), level: 'B-LTA', tsa, revocationProvider, docTimestampLength: 8192,
        });
        for (const signatureLength of [12288, 16384]) {
            const previous = extractExistingSignatures(parsePdfDocument(pdf));
            pdf = await extendLta(pdf, { tsa, revocationProvider, signatureLength });
            const keys = extractDssInfo(parsePdfDocument(pdf)).vriKeys;
            const expected = previous.map(sig =>
                createHash('sha1').update(Buffer.from(sig.contentsHexRaw, 'hex')).digest('hex').toUpperCase(),
            );
            expect(keys.sort()).toEqual(expected.sort());
        }
        expect(verifyPdf(pdf, { trustedCertificates: [pki.rootCertPem] }).valid).toBe(true);
    });

    function extensions(pdf: Buffer) {
        const doc = parsePdfDocument(pdf);
        const catalog = getObjectBody(doc, doc.rootRef.objNum)!;
        return resolveValue(doc, extractDictEntry(catalog, 'Extensions'));
    }

    it('declares combined PDF 1.7 extensions without losing unrelated catalog entries', async () => {
        const doc = await PDFDocument.create();
        doc.addPage();
        const vendor = { BaseVersion: '1.7', ExtensionLevel: 3, URL: 'Preserved' };
        const existing = doc.context.obj({ TEST: vendor, ADBE: doc.context.register(doc.context.obj(vendor)) });
        doc.catalog.set(PDFName.of('Extensions'), doc.context.register(existing));
        const bt = await signPdf(Buffer.from(await doc.save()), { signer: baselineSigner(), level: 'B-T', tsa });
        expect(extractDictEntry(extensions(bt)!, 'ESIC')).toContain('/ExtensionLevel 2');
        const lt = await addLtv(bt, { revocationProvider });
        const lta = await addDocTimestamp(lt, { tsa });
        for (const pdf of [lt, lta]) {
            const ext = extensions(pdf)!;
            expect(hasDuplicateDictKeys(ext)).toBe(false);
            expect(extractDictEntry(ext, 'TEST')).toContain('/ExtensionLevel 3');
            const adobe = extractDictEntry(ext, 'ADBE')!;
            expect(extractDictEntry(adobe, 'ExtensionLevel')).toBe('8');
            expect(extractDictEntry(adobe, 'URL')).toBe('/Preserved');
        }
    });

    it.each([null, { ESIC: null, ADBE: null }])('treats null extension entries as absent: %j', async (value) => {
        const doc = await PDFDocument.create();
        doc.addPage();
        doc.catalog.set(PDFName.of('Extensions'), value === null ? doc.context.obj(null) : doc.context.obj(value));
        const pdf = await signPdf(Buffer.from(await doc.save()), {
            signer: baselineSigner(), level: 'B-LT', tsa, revocationProvider,
        });
        expect(extractDictEntry(extensions(pdf)!, 'ADBE')).toContain('/ExtensionLevel 8');
    });

    it('accepts a leading PDF comment in an indirect extension dictionary', async () => {
        const doc = await PDFDocument.create();
        doc.addPage();
        const ref = doc.context.register(doc.context.obj({ Pad: 1, ESIC: { BaseVersion: '1.7', ExtensionLevel: 2 } }));
        doc.catalog.set(PDFName.of('Extensions'), ref);
        const pdf = Buffer.from(await doc.save({ useObjectStreams: false }));
        const marker = `${ref.objectNumber} 0 obj\n<<\n/Pad 1\n`;
        const offset = pdf.indexOf(marker);
        expect(offset).toBeGreaterThan(0);
        pdf.write(`${ref.objectNumber} 0 obj\n% note\n<<\n`, offset, 'latin1');
        const signed = await signPdf(pdf, { signer: baselineSigner() });
        expect(verifyPdf(signed, { trustedCertificates: [pki.rootCertPem] }).valid).toBe(true);
    });

    it('rejects malformed extension data instead of discarding existing declarations', async () => {
        const doc = await PDFDocument.create();
        doc.addPage();
        doc.catalog.set(PDFName.of('Extensions'), doc.context.obj({ ESIC: 2 }));
        await expect(signPdf(Buffer.from(await doc.save()), { signer: baselineSigner() }))
            .rejects.toMatchObject({ code: 'INVALID_PDF' });
    });

    it('preserves native timestamp indexing and extensions when the catalog sets PDF 2.0', async () => {
        const doc = await PDFDocument.create();
        doc.addPage();
        doc.catalog.set(PDFName.of('Version'), PDFName.of('2.0'));
        const pdf = await signPdf(Buffer.from(await doc.save()), {
            signer: baselineSigner(), level: 'B-LTA', tsa, revocationProvider,
        });
        const renewed = await extendLta(pdf, { tsa, revocationProvider });
        expect(extensions(renewed)).toBeUndefined();
        const timestamp = extractExistingSignatures(parsePdfDocument(pdf))[1]!;
        const key = createHash('sha1').update(timestamp.contentsDer).digest('hex').toUpperCase();
        expect(extractDssInfo(parsePdfDocument(renewed)).vriKeys).toContain(key);
    });

    it('enforces ETSI EN 319 142-1 Milestone 1: strict per-cert LTV, rejectRevoked, extendLta, /ESIC vs PDF 2.0, /VRI /TU, and RFC 5754', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        // 1. strictLtv rejects when TSA cert lacks OCSP/CRL even if signer cert has OCSP
        const signerOnlyOcsp = createSignedOcspResponse(pki, pki.rsaSignerCertPem, 'good');
        await expect(
            signPdf(classicPdf, {
                signer,
                level: 'B-LT',
                tsa,
                revocationProvider: {
                    async collectValidationData(certs) {
                        return { certs: [...certs, pki.rootCertDer], ocsps: [signerOnlyOcsp], crls: [] };
                    },
                },
            }),
        ).rejects.toSatisfy(
            (err: unknown) =>
                err instanceof PadesError &&
                err.code === 'LTV_INCOMPLETE' &&
                err.message.includes('NodePades Test TSA') &&
                err.partialPdf instanceof Buffer,
        );

        // 2. rejectRevoked rejects revoked signer with SIGNER_REVOKED and carries partialPdf
        await expect(
            signPdf(classicPdf, {
                signer,
                level: 'B-LT',
                tsa,
                rejectRevoked: true,
                revocationProvider: {
                    async collectValidationData(certs) {
                        return { certs: [...certs, pki.rootCertDer], ocsps: [], crls: [pki.revokedRsaCrlDer] };
                    },
                },
            }),
        ).rejects.toSatisfy(
            (err: unknown) =>
                err instanceof PadesError &&
                err.code === 'SIGNER_REVOKED' &&
                err.partialPdf instanceof Buffer,
        );

        // 3. extendLta() renews an existing B-LTA document (DSS -> DocTimeStamp) with /VRI /TU
        const initialLta = await signPdf(classicPdf, {
            signer,
            level: 'B-LTA',
            tsa,
            revocationProvider,
        });
        const renewedLta = await extendLta(initialLta, { tsa, revocationProvider });
        const renewedRes = verifyPdf(renewedLta, { trustedCertificates: [pki.rootCertPem] });
        expect(renewedRes.valid).toBe(true);
        expect(renewedRes.overallLevel).toBe('B-LTA');
        expect(renewedRes.signatures).toHaveLength(3); // Sig1 + DocTS1 + DocTS2
        const renewedText = renewedLta.toString('latin1');
        expect(extractDictEntry(extensions(renewedLta)!, 'ADBE')).toContain('/ExtensionLevel 8');
        expect(renewedText).toContain('/TU (D:');

        // 4. PDF 2.0 document does NOT get /Extensions << /ESIC /BaseVersion /1.7 ... >>
        const pdf20 = Buffer.from(classicPdf.toString('latin1').replace('%PDF-1.4', '%PDF-2.0'), 'latin1');
        const signedPdf20 = await signPdf(pdf20, { signer, level: 'B-B' });
        expect(verifyPdf(signedPdf20, { trustedCertificates: [pki.rootCertPem] }).valid).toBe(true);
        expect(signedPdf20.subarray(pdf20.length).toString('latin1')).not.toContain('/BaseVersion /1.7');

        // 5. RFC 5754 §2: SHA-256 digest AlgorithmIdentifier in CMS SignedData has absent parameters (1 child, no NULL)
        const parsed = parsePdfDocument(signedPdf20);
        const extracted = extractExistingSignatures(parsed)[0]!;
        const contentInfo = decodeDer(extracted.contentsDer);
        const signedData = contentInfo.children[1]!.children[0]!;
        const digestAlgorithms = signedData.children[1]!;
        const digestAlgId = digestAlgorithms.children[0]!;
        expect(digestAlgId.children).toHaveLength(1);
    });

    it('supports Milestone 2: signing pre-existing empty /Sig fields, /FieldMDP + /Lock, UTF-16 XMP PDF/A, /CalRGB, and Unicode Type0 CIDFont', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        // 1. Pre-existing empty /FT /Sig field in a template PDF signed in-place (preserving its object & /Rect)
        const docWithEmptySig = parsePdfDocument(classicPdf);
        const fieldObjNum = docWithEmptySig.size;
        const acroObjNum = fieldObjNum + 1;
        const fieldOff = classicPdf.length + 1;
        const fieldBody = `\n${fieldObjNum} 0 obj\n<< /Type /Annot /Subtype /Widget /FT /Sig /T (TemplateSig1) /Rect [50 50 250 110] /F 4 /P 3 0 R >>\nendobj\n`;
        const acroOff = classicPdf.length + fieldBody.length;
        const acroBody = `${acroObjNum} 0 obj\n<< /Fields [${fieldObjNum} 0 R] /SigFlags 1 >>\nendobj\n`;
        const pageOff = acroOff + acroBody.length;
        const pageBody = `3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> /Annots [${fieldObjNum} 0 R] >>\nendobj\n`;
        const catOff = pageOff + pageBody.length;
        const catBody = `1 0 obj\n<< /Type /Catalog /Pages 2 0 R /AcroForm ${acroObjNum} 0 R >>\nendobj\n`;
        const xrefOff = catOff + catBody.length;
        const templateXref =
            `xref\n` +
            `1 1\n${String(catOff).padStart(10, '0')} 00000 n \n` +
            `3 1\n${String(pageOff).padStart(10, '0')} 00000 n \n` +
            `${fieldObjNum} 2\n` +
            `${String(fieldOff).padStart(10, '0')} 00000 n \n` +
            `${String(acroOff).padStart(10, '0')} 00000 n \n` +
            `trailer\n<< /Size ${acroObjNum + 1} /Root 1 0 R /Prev ${docWithEmptySig.lastStartXref} >>\n` +
            `startxref\n${xrefOff}\n%%EOF\n`;
        const templatePdf = Buffer.concat([
            classicPdf,
            Buffer.from(fieldBody + acroBody + pageBody + catBody + templateXref, 'latin1'),
        ]);

        const signedTemplate = await signPdf(templatePdf, {
            signer,
            level: 'B-B',
            fieldName: 'TemplateSig1',
            fieldMdp: { action: 'Include', fields: ['Amount', 'Date'] },
        });
        const tplRes = verifyPdf(signedTemplate, { trustedCertificates: [pki.rootCertPem] });
        expect(tplRes.valid).toBe(true);
        expect(tplRes.signatures).toHaveLength(1);
        expect(tplRes.signatures[0]!.fieldName).toBe('TemplateSig1');
        expect(tplRes.signatures[0]!.fieldMdp).toEqual({ action: 'Include', fields: ['Amount', 'Date'] });
        const tplTail = signedTemplate.subarray(templatePdf.length).toString('latin1');
        expect(tplTail).toContain('/Type /SigFieldLock');
        expect(tplTail).toMatch(/\/Lock\s+\d+\s+0\s+R/);
        expect(tplTail).toContain('/Data 1 0 R');

        // 1b. RFC 8017 §9.2: raw PKCS#11 CKM_RSA_PKCS signing over toBeSigned.digestInfoDer MUST verify
        const { privateEncrypt, constants: cConsts } = await import('node:crypto');
        const pkcs11Prep = prepareSignature(classicPdf, { certificate: pki.rsaSignerCertPem });
        const rawPkcs11Sig = privateEncrypt(
            { key: pki.rsaSignerKeyPem, padding: cConsts.RSA_PKCS1_PADDING },
            pkcs11Prep.toBeSigned.digestInfoDer,
        );
        const pkcs11Signed = await finalizeSignature(pkcs11Prep.preparedPdf, pkcs11Prep.state, {
            signatureValue: rawPkcs11Sig,
            certificateChain: [pki.rootCertPem],
        });
        expect(verifyPdf(pkcs11Signed, { trustedCertificates: [pki.rootCertPem] }).valid).toBe(true);

        // 1c. Nested form field (inv.Amount) locked by /FieldMDP under DocMDP P=2 MUST fail when modified
        const baseDoc = parsePdfDocument(classicPdf);
        const parentObjNum = baseDoc.size;
        const childObjNum = parentObjNum + 1;
        const formAcroNum = parentObjNum + 2;
        const parentOff = classicPdf.length + 1;
        const parentObj = `\n${parentObjNum} 0 obj\n<< /T (inv) /Kids [${childObjNum} 0 R] >>\nendobj\n`;
        const childOff = classicPdf.length + parentObj.length;
        const childObj = `${childObjNum} 0 obj\n<< /Type /Annot /Subtype /Widget /FT /Tx /T (Amount) /V (100) /Parent ${parentObjNum} 0 R /Rect [10 10 90 30] /P 3 0 R >>\nendobj\n`;
        const formAcroOff = childOff + childObj.length;
        const formAcroObj = `${formAcroNum} 0 obj\n<< /Fields [${parentObjNum} 0 R] >>\nendobj\n`;
        const formPageOff = formAcroOff + formAcroObj.length;
        const formPageObj = `3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> /Annots [${childObjNum} 0 R] >>\nendobj\n`;
        const formCatOff = formPageOff + formPageObj.length;
        const formCatObj = `1 0 obj\n<< /Type /Catalog /Pages 2 0 R /AcroForm ${formAcroNum} 0 R >>\nendobj\n`;
        const formXrefOff = formCatOff + formCatObj.length;
        const formXref =
            `xref\n` +
            `1 1\n${String(formCatOff).padStart(10, '0')} 00000 n \n` +
            `3 1\n${String(formPageOff).padStart(10, '0')} 00000 n \n` +
            `${parentObjNum} 3\n` +
            `${String(parentOff).padStart(10, '0')} 00000 n \n` +
            `${String(childOff).padStart(10, '0')} 00000 n \n` +
            `${String(formAcroOff).padStart(10, '0')} 00000 n \n` +
            `trailer\n<< /Size ${formAcroNum + 1} /Root 1 0 R /Prev ${baseDoc.lastStartXref} >>\n` +
            `startxref\n${formXrefOff}\n%%EOF\n`;
        const nestedFormPdf = Buffer.concat([
            classicPdf,
            Buffer.from(parentObj + childObj + formAcroObj + formPageObj + formCatObj + formXref, 'latin1'),
        ]);
        const lockedSig1 = await signPdf(nestedFormPdf, {
            signer,
            level: 'B-B',
            docMdpPermission: 2,
            fieldMdp: { action: 'Include', fields: ['inv.Amount'] },
        });
        const lockedDoc1 = parsePdfDocument(lockedSig1);
        const modChildOff = lockedSig1.length + 1;
        const modChildObj = `\n${childObjNum} 0 obj\n<< /Type /Annot /Subtype /Widget /FT /Tx /T (Amount) /V (999999) /Parent ${parentObjNum} 0 R /Rect [10 10 90 30] /P 3 0 R >>\nendobj\n`;
        const modXrefOff = lockedSig1.length + modChildObj.length;
        const modXref =
            `xref\n${childObjNum} 1\n${String(modChildOff).padStart(10, '0')} 00000 n \n` +
            `trailer\n<< /Size ${lockedDoc1.size} /Root 1 0 R /Prev ${lockedDoc1.lastStartXref} >>\n` +
            `startxref\n${modXrefOff}\n%%EOF\n`;
        const tamperedNested = Buffer.concat([lockedSig1, Buffer.from(modChildObj + modXref, 'latin1')]);
        const counterSignedNested = await signPdf(tamperedNested, { signer, level: 'B-B' });
        const nestedRes = verifyPdf(counterSignedNested, { trustedCertificates: [pki.rootCertPem] });
        expect(nestedRes.valid).toBe(false);
        expect(nestedRes.signatures[0]!.errors.some((e) => e.includes('locked by /FieldMDP'))).toBe(true);

        // 2. XMP UTF-8 and UTF-16BE PDF/A detection
        const xmpUtf8 = Buffer.from('<x:xmpmeta><pdfaid:part>2</pdfaid:part><pdfaid:conformance>B</pdfaid:conformance></x:xmpmeta>', 'utf8');
        expect(parsePdfAFromXmp(xmpUtf8)).toEqual({ isPdfA: true, part: 2, conformance: 'B' });

        const xmpStr = '<x:xmpmeta pdfaid:part="1" pdfaid:conformance="B"/>';
        const xmpUtf16Be = Buffer.alloc(2 + xmpStr.length * 2);
        xmpUtf16Be[0] = 0xfe;
        xmpUtf16Be[1] = 0xff;
        for (let i = 0; i < xmpStr.length; i++) xmpUtf16Be.writeUInt16BE(xmpStr.charCodeAt(i), 2 + i * 2);
        expect(parsePdfAFromXmp(xmpUtf16Be)).toEqual({ isPdfA: true, part: 1, conformance: 'B' });

        // 3. PDF/A visible signature uses device-independent /CalRGB (never raw /DeviceRGB rg/RG)
        //    and switches to Unicode Type0 / CIDFontType2 + /ToUnicode when text contains non-WinAnsi chars
        const systemTtf = '/System/Library/Fonts/Supplemental/Arial.ttf';
        if (existsSync(systemTtf)) {
            const fontData = readFileSync(systemTtf);
            const unicodePdfA = await signPdf(classicPdf, {
                signer,
                level: 'B-B',
                pdfA: true,
                visible: {
                    rect: [50, 50, 240, 65],
                    fontData,
                    textLines: ['Podpisano: Łódź', 'Москва / București'],
                },
            });
            expect(verifyPdf(unicodePdfA, { trustedCertificates: [pki.rootCertPem] }).valid).toBe(true);
            const tail = unicodePdfA.subarray(classicPdf.length).toString('latin1');
            expect(tail).toContain('/CalRGB');
            expect(tail).toContain('/Subtype /Type0');
            expect(tail).toContain('/Subtype /CIDFontType2');
            expect(tail).toContain('/Encoding /Identity-H');
            expect(tail).toContain('/ToUnicode');
        }
    });

    it('supports Milestone 3: Ed25519 (RFC 8419), PAdES-EPES signaturePolicy, commitmentType (no /Reason), ETSI 319 102-1 status/POE, and QCStatements', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        // 1. PAdES-EPES (signaturePolicy) + commitmentType ('proofOfApproval') suppresses /Reason per EN 319 142-1 Table 1
        const policyHash = (await import('node:crypto'))
            .createHash('sha256')
            .update('sample-policy-document')
            .digest();
        const epesPdf = await signPdf(classicPdf, {
            signer,
            level: 'B-LTA',
            tsa,
            revocationProvider,
            reason: 'Should be suppressed because commitmentType is set',
            signaturePolicy: {
                oid: '2.16.380.1.1.1',
                hashAlgorithm: 'sha256',
                hashValue: policyHash,
                qualifierUri: 'https://example.org/policy.pdf',
            },
            commitmentType: 'proofOfApproval',
        });
        const epesRes = verifyPdf(epesPdf, { trustedCertificates: [pki.rootCertPem] });
        expect(epesRes.valid).toBe(true);
        expect(epesRes.status).toBe('TOTAL_PASSED');
        expect(epesRes.signatures[0]!.status).toBe('TOTAL_PASSED');
        expect(epesRes.signatures[0]!.subIndication).toBeUndefined();
        expect(epesRes.signatures[0]!.signaturePolicyOid).toBe('2.16.380.1.1.1');
        expect(epesRes.signatures[0]!.commitmentTypeOid).toBe('1.2.840.113549.1.9.16.6.5');
        expect(epesRes.signatures[0]!.reason).toBeUndefined();
        expect(epesRes.signatures[0]!.bestSignatureTime).toBeInstanceOf(Date);
        expect(epesRes.signatures[0]!.signerCertificate?.eidasQualification).toBe('AdES');

        // 2. ETSI EN 319 102-1 status & subIndications (INDETERMINATE when untrusted / expired, TOTAL_FAILED on hash failure)
        const untrusted = verifyPdf(epesPdf);
        expect(untrusted.status).toBe('INDETERMINATE');
        expect(untrusted.signatures[0]!.subIndication).toBe('NO_CERTIFICATE_CHAIN_FOUND');

        const tamperedEpes = Buffer.from(epesPdf);
        const helloIdx = tamperedEpes.indexOf(Buffer.from('Hello PAdES!', 'ascii'));
        tamperedEpes[helloIdx] = 'Z'.charCodeAt(0);
        const tamperedRes = verifyPdf(tamperedEpes, { trustedCertificates: [pki.rootCertPem] });
        expect(tamperedRes.status).toBe('TOTAL_FAILED');
        expect(tamperedRes.signatures[0]!.subIndication).toBe('HASH_FAILURE');

        // 3. Ed25519 (RFC 8419) end-to-end signing & verification using real OpenSSL Ed25519 cert
        const edKeyPath = join(pki.dir, 'ed25519.key');
        const edCsrPath = join(pki.dir, 'ed25519.csr');
        const edCrtPath = join(pki.dir, 'ed25519.crt');
        execFileSync('openssl', ['genpkey', '-algorithm', 'ED25519', '-out', edKeyPath], { stdio: 'pipe' });
        execFileSync('openssl', ['req', '-new', '-key', edKeyPath, '-subj', '/CN=Elena Ed25519', '-out', edCsrPath], {
            stdio: 'pipe',
        });
        execFileSync(
            'openssl',
            [
                'x509',
                '-req',
                '-in',
                edCsrPath,
                '-CA',
                join(pki.dir, 'root.crt'),
                '-CAkey',
                join(pki.dir, 'root.key'),
                '-CAcreateserial',
                '-days',
                '365',
                '-extfile',
                join(pki.dir, 'ca.cnf'),
                '-extensions',
                'v3_signer',
                '-out',
                edCrtPath,
            ],
            { stdio: 'pipe' },
        );
        const edCertPem = readFileSync(edCrtPath, 'utf8');
        const edKeyPem = readFileSync(edKeyPath, 'utf8');
        const { sign: cryptoSign } = await import('node:crypto');
        const edSigner = {
            getCertificate: () => edCertPem,
            getCertificateChain: () => [pki.rootCertPem],
            sign: async ({ signedAttrsDer }: { signedAttrsDer: Buffer }) =>
                cryptoSign(null, signedAttrsDer, edKeyPem),
        };
        const edSigned = await signPdf(classicPdf, { signer: edSigner, level: 'B-B' });
        const edRes = verifyPdf(edSigned, { trustedCertificates: [pki.rootCertPem] });
        expect(edRes.valid).toBe(true);
        expect(edRes.status).toBe('TOTAL_PASSED');
        expect(edRes.signatures[0]!.signerCertificate?.subject).toContain('Elena Ed25519');

        // 4. RFC 8419 §3.1: Ed25519 with non-SHA-512 hashAlgorithm MUST throw UNSUPPORTED_ALGORITHM
        await expect(
            signPdf(classicPdf, { signer: edSigner, level: 'B-B', hashAlgorithm: 'sha256' }),
        ).rejects.toSatisfy(
            (err: unknown) => err instanceof PadesError && err.code === 'UNSUPPORTED_ALGORITHM',
        );

        // 5. Untrusted DocTimeStamp MUST NOT grant POE / bestSignatureTime to an earlier signature
        const bbOnly = await signPdf(classicPdf, { signer, level: 'B-B' });
        const withDocTs = await addDocTimestamp(bbOnly, { tsa });
        // Verify with untrustedCaCertPem: DocTimeStamp is untrusted -> sig[0] must NOT inherit its POE
        const untrustedPoeRes = verifyPdf(withDocTs, { trustedCertificates: [pki.untrustedCaCertPem] });
        expect(untrustedPoeRes.valid).toBe(false);
        expect(untrustedPoeRes.signatures[0]!.bestSignatureTime).toBeUndefined();

        // 6. v0.4.2 hardening: allowUntrusted -> INDETERMINATE (never TOTAL_PASSED) & no eidasQualification
        const allowUntrustedCheck = verifyPdf(bbOnly, { allowUntrusted: true });
        expect(allowUntrustedCheck.valid).toBe(true);
        expect(allowUntrustedCheck.status).toBe('INDETERMINATE');
        expect(allowUntrustedCheck.signatures[0]!.subIndication).toBe('NO_CERTIFICATE_CHAIN_FOUND');
        expect(allowUntrustedCheck.signatures[0]!.signerCertificate?.eidasQualification).toBeUndefined();

        // 7. v0.4.2 hardening: requireRevocationData on B-B (no /DSS) -> INDETERMINATE / TRY_LATER
        const strictRevRes = verifyPdf(bbOnly, {
            trustedCertificates: [pki.rootCertPem],
            requireRevocationData: true,
        });
        expect(strictRevRes.status).toBe('INDETERMINATE');
        expect(strictRevRes.signatures[0]!.subIndication).toBe('TRY_LATER');

        // 8. v0.4.2 hardening: B-T -> DocTimeStamp -> addLtv MUST be classified B-LT,
        //    whereas B-LTA -> addLtv (updating /DSS after DocTS) MUST remain B-LTA
        const btSig = await signPdf(classicPdf, { signer, level: 'B-T', tsa });
        const btDocTs = await addDocTimestamp(btSig, { tsa });
        const btDocTsThenLtv = await addLtv(btDocTs, { revocationProvider });
        const orderRes = verifyPdf(btDocTsThenLtv, { trustedCertificates: [pki.rootCertPem] });
        expect(orderRes.valid).toBe(true);
        expect(orderRes.overallLevel).toBe('B-LT');

        const ltaThenLtv = await addLtv(epesPdf, { revocationProvider });
        const ltaThenLtvRes = verifyPdf(ltaThenLtv, { trustedCertificates: [pki.rootCertPem] });
        expect(ltaThenLtvRes.valid).toBe(true);
        expect(ltaThenLtvRes.overallLevel).toBe('B-LTA');

        // Polyglot trailing payload (even with a copied `startxref N %%EOF` tail) after a DSS update MUST fail
        const smuggledEof = Buffer.concat([ltaThenLtv, Buffer.from('\n% smuggled payload\n%%EOF\n', 'ascii')]);
        expect(verifyPdf(smuggledEof, { trustedCertificates: [pki.rootCertPem] }).valid).toBe(false);
        const lastSx = ltaThenLtv.lastIndexOf(Buffer.from('startxref', 'ascii'));
        const copiedTail = ltaThenLtv.subarray(lastSx);
        const smuggledCopiedTail = Buffer.concat([
            ltaThenLtv,
            Buffer.from('\n1 0 obj\n<< /Evil true >>\nendobj\n', 'ascii'),
            copiedTail,
        ]);
        expect(verifyPdf(smuggledCopiedTail, { trustedCertificates: [pki.rootCertPem] }).valid).toBe(false);

        // 9. v0.4.2 hardening: IPv6 canonicalized loopback (::127.0.0.1 -> ::7f00:1) blocked; invalid policy hash rejected
        await expect(assertSafeRevocationUrl('http://[::127.0.0.1]/ocsp')).rejects.toThrow(/Blocked/);
        await expect(assertSafeRevocationUrl('http://[::169.254.169.254]/latest')).rejects.toThrow(/Blocked/);
        await expect(
            signPdf(classicPdf, {
                signer,
                level: 'B-B',
                signaturePolicy: { oid: '1.2.3.4', hashAlgorithm: 'sha256', hashValue: Buffer.from([1, 2, 3]) },
            }),
        ).rejects.toSatisfy(
            (err: unknown) => err instanceof PadesError && err.code === 'CONFIGURATION_ERROR',
        );
    });

    it('supports full PAdES conformance: signerAttributes, signaturePolicyStore, contentTimestamp, SHA-3, Ed448 (SHAKE256), and adbe.pkcs7.detached', async () => {
        const { createHash, sign: cryptoSign } = await import('node:crypto');
        const rsaSigner = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        // 1. Table 1 optional attributes: signerAttributes (claimedRoles) + signaturePolicyStore + real contentTimestamp
        const policyDoc = Buffer.from('Sample ETSI signature policy document');
        const fullAttrsPdf = await signPdf(classicPdf, {
            signer: rsaSigner,
            level: 'B-T',
            tsa: createMockTsaClient(pki, { stepSeconds: 1, ordering: true }),
            includeContentTimestamp: true,
            signaturePolicy: {
                oid: '2.16.380.1.1.2',
                hashAlgorithm: 'sha256',
                hashValue: createHash('sha256').update(policyDoc).digest(),
            },
            signaturePolicyStore: {
                oid: '2.16.380.1.1.2',
                document: policyDoc,
            },
            signerAttributes: {
                claimedRoles: ['Chief Legal Officer', 'Authorized Signatory'],
            },
        });
        const fullAttrsRes = verifyPdf(fullAttrsPdf, { trustedCertificates: [pki.rootCertPem] });
        expect(fullAttrsRes.valid).toBe(true);
        expect(fullAttrsRes.status).toBe('TOTAL_PASSED');
        expect(fullAttrsRes.signatures[0]!.claimedRoles).toEqual([
            'Chief Legal Officer',
            'Authorized Signatory',
        ]);
        expect(fullAttrsRes.signatures[0]!.hasContentTimestamp).toBe(true);
        expect(fullAttrsRes.signatures[0]!.hasSignaturePolicyStore).toBe(true);

        // Negative test: unrelated contentTimestamp token MUST fail verification
        const badContentTsToken = await tsa.getTimestampToken(
            createHash('sha256').update('wrong-content').digest(),
            'sha256',
        );
        const badContentTsPdf = await signPdf(classicPdf, {
            signer: rsaSigner,
            level: 'B-B',
            contentTimestampTokenDer: badContentTsToken,
        });
        const badContentTsRes = verifyPdf(badContentTsPdf, { trustedCertificates: [pki.rootCertPem] });
        expect(badContentTsRes.valid).toBe(false);
        expect(badContentTsRes.signatures[0]!.errors.some((e) => e.includes('Content timestamp invalid'))).toBe(true);

        // 2. SHA-3 (sha3-256) with ECDSA (ETSI TS 119 312)
        const ecSha3Signer = createAsyncTestSigner({
            certPem: pki.ecSignerCertPem,
            keyPem: pki.ecSignerKeyPem,
            chainPems: [pki.rootCertPem],
            signatureAlgorithm: 'ecdsa',
        });
        const sha3Pdf = await signPdf(classicPdf, {
            signer: ecSha3Signer,
            level: 'B-B',
            hashAlgorithm: 'sha3-256',
        });
        const sha3Res = verifyPdf(sha3Pdf, { trustedCertificates: [pki.rootCertPem] });
        expect(sha3Res.valid).toBe(true);
        expect(sha3Res.status).toBe('TOTAL_PASSED');

        // 3. Ed448 end-to-end signing & verification with SHAKE256 (RFC 8419 §3.2)
        const ed448KeyPath = join(pki.dir, 'ed448.key');
        const ed448CsrPath = join(pki.dir, 'ed448.csr');
        const ed448CrtPath = join(pki.dir, 'ed448.crt');
        execFileSync('openssl', ['genpkey', '-algorithm', 'ED448', '-out', ed448KeyPath], { stdio: 'pipe' });
        execFileSync('openssl', ['req', '-new', '-key', ed448KeyPath, '-subj', '/CN=Marco Ed448', '-out', ed448CsrPath], {
            stdio: 'pipe',
        });
        execFileSync(
            'openssl',
            [
                'x509',
                '-req',
                '-in',
                ed448CsrPath,
                '-CA',
                join(pki.dir, 'root.crt'),
                '-CAkey',
                join(pki.dir, 'root.key'),
                '-CAcreateserial',
                '-days',
                '365',
                '-extfile',
                join(pki.dir, 'ca.cnf'),
                '-extensions',
                'v3_signer',
                '-out',
                ed448CrtPath,
            ],
            { stdio: 'pipe' },
        );
        const ed448Signer = {
            getCertificate: () => readFileSync(ed448CrtPath, 'utf8'),
            getCertificateChain: () => [pki.rootCertPem],
            sign: async ({ signedAttrsDer }: { signedAttrsDer: Buffer }) =>
                cryptoSign(null, signedAttrsDer, readFileSync(ed448KeyPath, 'utf8')),
        };
        const ed448Pdf = await signPdf(classicPdf, { signer: ed448Signer, level: 'B-B' });
        const ed448Res = verifyPdf(ed448Pdf, { trustedCertificates: [pki.rootCertPem] });
        expect(ed448Res.valid).toBe(true);
        expect(ed448Res.status).toBe('TOTAL_PASSED');
        expect(ed448Res.signatures[0]!.signerCertificate?.subject).toContain('Marco Ed448');

        // 4. EN 319 142-2 adbe.pkcs7.detached profile
        const pkcs7Pdf = await signPdf(classicPdf, {
            signer: rsaSigner,
            level: 'B-B',
            subFilter: 'adbe.pkcs7.detached',
        });
        const pkcs7Res = verifyPdf(pkcs7Pdf, { trustedCertificates: [pki.rootCertPem] });
        expect(pkcs7Res.valid).toBe(true);
        expect(pkcs7Res.signatures[0]!.subFilter).toBe('adbe.pkcs7.detached');

        // 5. EN 319 102-1 revocation freshness: expired CRL nextUpdate under requireRevocationData -> REVOCATION_OUT_OF_BOUNDS_NO_POE
        const bltPdf = await signPdf(classicPdf, {
            signer: rsaSigner,
            level: 'B-LT',
            tsa,
            revocationProvider,
        });
        const afterCrlExpiry = new Date(Date.now() + 60 * 24 * 60 * 60 * 1000); // +60 days (CRL valid 30 days)
        const staleRes = verifyPdf(bltPdf, {
            trustedCertificates: [pki.rootCertPem],
            validationDate: afterCrlExpiry,
            requireRevocationData: true,
        });
        expect(staleRes.status).toBe('INDETERMINATE');
        expect(staleRes.signatures[0]!.subIndication).toBe('REVOCATION_OUT_OF_BOUNDS_NO_POE');

        // 6. Revoked embedded TSA certificate MUST map to INDETERMINATE / REVOKED_CA_NO_POE (flags preserved)
        const goodSignerOcsp = createSignedOcspResponse(pki, pki.rsaSignerCertPem, 'good');
        const revokedTsaOcsp = createSignedOcspResponse(pki, pki.tsaCertPem, 'revoked');
        const revokedTsaPdf = await signPdf(classicPdf, {
            signer: rsaSigner,
            level: 'B-LT',
            tsa,
            revocationProvider: {
                async collectValidationData(certs) {
                    return { certs: [...certs, pki.rootCertDer], ocsps: [goodSignerOcsp, revokedTsaOcsp], crls: [] };
                },
            },
        });
        const revokedTsaRes = verifyPdf(revokedTsaPdf, { trustedCertificates: [pki.rootCertPem] });
        expect(revokedTsaRes.valid).toBe(false);
        expect(revokedTsaRes.signatures[0]!.status).toBe('INDETERMINATE');
        expect(revokedTsaRes.signatures[0]!.subIndication).toBe('REVOKED_CA_NO_POE');
    });

    it('enforces SPUserNotice + SignaturePolicyStore hash/OID, ESSCertIDv2 IssuerSerial, full contentTimestamp validation, SHA-3 CRL, and OCSP SHA-256 + Nonce', async () => {
        const { createHash, randomBytes, sign: cryptoSign } = await import('node:crypto');
        const {
            encodeAlgorithmIdentifier,
            encodeBitString,
            encodeContext,
            encodeGeneralizedTime,
            encodeInteger,
            encodeOctetString,
            encodeSequence,
        } = await import('../src/asn1/der.js');
        const { OID } = await import('../src/asn1/oids.js');
        const { parseCertificate } = await import('../src/asn1/x509.js');
        const { parseCmsSignedData, verifyEssCertId } = await import('../src/cms/parser.js');
        const { buildOcspRequest } = await import('../src/revocation/client.js');
        const { verifyCrlForCertificate, verifyOcspForCertificate } = await import('../src/revocation/verify.js');

        const rsaSigner = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        // 1. SPUserNotice + SignaturePolicyStore (distinct SPDocSpecification OID per ETSI EN 319 122-1 §5.2.9)
        const policyDoc = Buffer.from('Official Corporate Signing Policy v2');
        const policyHash = createHash('sha256').update(policyDoc).digest();
        const noticeText = 'Signed under Corporate Policy v2';
        const validPolicyPdf = await signPdf(classicPdf, {
            signer: rsaSigner,
            level: 'B-B',
            signaturePolicy: {
                oid: '2.16.380.1.1.99',
                hashAlgorithm: 'sha256',
                hashValue: policyHash,
                qualifierUri: 'https://example.org/policy/v2',
                userNotice: noticeText,
            },
            signaturePolicyStore: {
                // SPDocSpecification identifies the format spec, NOT sigPolicyId (distinct OID MUST be accepted)
                oid: '0.4.0.1733.2.1',
                document: policyDoc,
            },
        });
        const validPolicyRes = verifyPdf(validPolicyPdf, { trustedCertificates: [pki.rootCertPem] });
        expect(validPolicyRes.valid).toBe(true);
        expect(validPolicyRes.status).toBe('TOTAL_PASSED');

        // Confirm SPUserNotice explicitText is actually encoded inside the CMS SignedAttributes
        const parsedDoc = parsePdfDocument(validPolicyPdf);
        const extracted = extractExistingSignatures(parsedDoc);
        expect(extracted[0]!.contentsDer.includes(Buffer.from(noticeText, 'utf8'))).toBe(true);

        // RFC 5126 DisplayText SIZE (1..200): reject empty or >200 char userNotice
        await expect(
            signPdf(classicPdf, {
                signer: rsaSigner,
                level: 'B-B',
                signaturePolicy: {
                    oid: '2.16.380.1.1.99',
                    hashAlgorithm: 'sha256',
                    hashValue: policyHash,
                    userNotice: 'x'.repeat(201),
                },
            }),
        ).rejects.toSatisfy(
            (err: unknown) => err instanceof PadesError && err.code === 'CONFIGURATION_ERROR',
        );

        // Tampered policy store document hash MUST fail verification
        const badPolicyDocPdf = await signPdf(classicPdf, {
            signer: rsaSigner,
            level: 'B-B',
            signaturePolicy: {
                oid: '2.16.380.1.1.99',
                hashAlgorithm: 'sha256',
                hashValue: policyHash,
            },
            signaturePolicyStore: {
                oid: '0.4.0.1733.2.1',
                document: Buffer.from('Tampered policy document'),
            },
        });
        const badPolicyDocRes = verifyPdf(badPolicyDocPdf, { trustedCertificates: [pki.rootCertPem] });
        expect(badPolicyDocRes.valid).toBe(false);
        expect(
            badPolicyDocRes.signatures[0]!.errors.some((e) => e.includes('SignaturePolicyStore document digest')),
        ).toBe(true);

        // Fail-closed: SignaturePolicyStore without SignaturePolicyId MUST fail verification
        const orphanStorePdf = await signPdf(classicPdf, {
            signer: rsaSigner,
            level: 'B-B',
            signaturePolicyStore: {
                uri: 'https://example.org/spec/txt',
                document: policyDoc,
            },
        });
        const orphanStoreRes = verifyPdf(orphanStorePdf, { trustedCertificates: [pki.rootCertPem] });
        expect(orphanStoreRes.valid).toBe(false);
        expect(
            orphanStoreRes.signatures[0]!.errors.some((e) =>
                e.includes('SignaturePolicyStore unsigned attribute is present without a matching SignaturePolicyId'),
            ),
        ).toBe(true);

        // 2. ESSCertIDv2 IssuerSerial verification (matching passes; wrong serial, wrong issuer, or malformed fails; absent passes)
        const parsedCms = parseCmsSignedData(extracted[0]!.contentsDer);
        expect(verifyEssCertId(parsedCms)).toBe(true);
        expect(parsedCms.signerInfo.essCertIdV2Hashes[0]!.issuerSerial?.serialNumberDer).toBeDefined();
        const baseEss = parsedCms.signerInfo.essCertIdV2Hashes[0]!;
        expect(
            verifyEssCertId({
                ...parsedCms,
                signerInfo: {
                    ...parsedCms.signerInfo,
                    essCertIdV2Hashes: [
                        {
                            ...baseEss,
                            issuerSerial: {
                                issuerDer: baseEss.issuerSerial!.issuerDer,
                                serialNumberDer: encodeInteger(999999999),
                            },
                        },
                    ],
                },
            }),
        ).toBe(false);
        expect(
            verifyEssCertId({
                ...parsedCms,
                signerInfo: {
                    ...parsedCms.signerInfo,
                    essCertIdV2Hashes: [
                        {
                            ...baseEss,
                            issuerSerial: {
                                issuerDer: Buffer.from([0x30, 0x00]),
                                serialNumberDer: baseEss.issuerSerial!.serialNumberDer,
                            },
                        },
                    ],
                },
            }),
        ).toBe(false);
        expect(
            verifyEssCertId({
                ...parsedCms,
                signerInfo: {
                    ...parsedCms.signerInfo,
                    essCertIdV2Hashes: [{ ...baseEss, issuerSerial: undefined }],
                },
            }),
        ).toBe(true);

        // 3. Full contentTimestamp validation:
        //    3a. contentTimestamp detail populated & addLtv actually passes contentTimestamp TSA cert to revocationProvider
        const contentTsPdf = await signPdf(classicPdf, {
            signer: rsaSigner,
            level: 'B-B',
            tsa,
            includeContentTimestamp: true,
        });
        const contentTsRes = verifyPdf(contentTsPdf, { trustedCertificates: [pki.rootCertPem] });
        expect(contentTsRes.valid).toBe(true);
        expect(contentTsRes.signatures[0]!.contentTimestamp?.valid).toBe(true);
        expect(contentTsRes.signatures[0]!.contentTimestamp?.genTime).toBeInstanceOf(Date);

        const tsaCertFp = parseCertificate(pki.tsaCertPem).fingerprint256;
        const collectedFingerprints: string[] = [];
        const goodSignerOcsp = createSignedOcspResponse(pki, pki.rsaSignerCertPem, 'good');
        const goodTsaOcsp = createSignedOcspResponse(pki, pki.tsaCertPem, 'good');
        const contentTsBltPdf = await addLtv(contentTsPdf, {
            strictLtv: true,
            revocationProvider: {
                async collectValidationData(certs) {
                    for (const c of certs) collectedFingerprints.push(parseCertificate(c).fingerprint256);
                    return { certs: [...certs, pki.rootCertDer], ocsps: [goodSignerOcsp, goodTsaOcsp], crls: [] };
                },
            },
        });
        expect(collectedFingerprints).toContain(tsaCertFp);
        const contentTsBltRes = verifyPdf(contentTsBltPdf, { trustedCertificates: [pki.rootCertPem] });
        expect(contentTsBltRes.valid).toBe(true);
        expect(contentTsBltRes.status).toBe('TOTAL_PASSED');

        //    3b. Revoked contentTimestamp TSA cert in /DSS MUST fail verification
        const revokedTsaOcsp = createSignedOcspResponse(pki, pki.tsaCertPem, 'revoked');
        const contentTsWithRevokedTsa = await addLtv(contentTsPdf, {
            revocationProvider: {
                async collectValidationData(certs) {
                    return { certs: [...certs, pki.rootCertDer], ocsps: [goodSignerOcsp, revokedTsaOcsp], crls: [] };
                },
            },
        });
        const revokedContentTsRes = verifyPdf(contentTsWithRevokedTsa, {
            trustedCertificates: [pki.rootCertPem],
        });
        expect(revokedContentTsRes.valid).toBe(false);
        expect(revokedContentTsRes.signatures[0]!.subIndication).toBe('REVOKED_CA_NO_POE');

        //    3c. Temporal ordering violation: contentTimestamp.genTime > signatureTimestamp.genTime MUST fail
        const fixedSigningDate = new Date();
        const futureTsa = createMockTsaClient(pki, {
            genTime: new Date(Date.now() + 60 * 1000),
        });
        const earlierTsa = createMockTsaClient(pki, {
            genTime: new Date(Date.now() + 5 * 1000),
        });
        const prep = prepareSignature(classicPdf, {
            certificate: pki.rsaSignerCertPem,
            signingDate: fixedSigningDate,
        });
        const signedBytes = extractSignedBytes(prep.preparedPdf, prep.state.byteRange);
        const futureContentTs = await futureTsa.getTimestampToken(
            createHash('sha256').update(signedBytes).digest(),
            'sha256',
        );
        const badOrderPrep = prepareSignature(classicPdf, {
            certificate: pki.rsaSignerCertPem,
            signingDate: fixedSigningDate,
            contentTimestampTokenDer: futureContentTs,
        });
        const badOrderSig = await rsaSigner.sign(badOrderPrep.toBeSigned);
        const badOrderPdf = await finalizeSignature(badOrderPrep.preparedPdf, badOrderPrep.state, {
            signatureValue: badOrderSig,
            certificateChain: [pki.rootCertPem],
            level: 'B-T',
            tsa: earlierTsa,
        });
        const badOrderRes = verifyPdf(badOrderPdf, { trustedCertificates: [pki.rootCertPem] });
        expect(badOrderRes.valid).toBe(false);
        expect(badOrderRes.signatures[0]!.contentTimestamp?.valid).toBe(true);
        expect(
            badOrderRes.signatures[0]!.errors.some((e) => e.includes('is later than signature timestamp genTime')),
        ).toBe(true);

        // 4. SHA-3 signature algorithm support in CRL verification (RSASSA_PKCS1V15_WITH_SHA3_256)
        const rootCert = parseCertificate(pki.rootCertPem);
        const signerCert = parseCertificate(pki.rsaSignerCertPem);
        const now = new Date();
        const nextMonth = new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000);
        const sha3SigAlg = encodeAlgorithmIdentifier(OID.RSASSA_PKCS1V15_WITH_SHA3_256);
        const tbsCrl = encodeSequence([
            encodeInteger(1),
            sha3SigAlg,
            rootCert.subjectDer,
            encodeGeneralizedTime(now),
            encodeGeneralizedTime(nextMonth),
        ]);
        const crlSig = cryptoSign('sha3-256', tbsCrl, pki.rootKeyPem);
        const sha3CrlDer = encodeSequence([tbsCrl, sha3SigAlg, encodeBitString(crlSig)]);
        const sha3CrlRes = verifyCrlForCertificate(sha3CrlDer, signerCert, rootCert);
        expect(sha3CrlRes?.signatureValid).toBe(true);
        expect(sha3CrlRes?.status).toBe('good');

        // 5. OCSP CertID SHA-256 + RFC 8954 OCSP Nonce (buildOcspRequest & verifyOcspForCertificate)
        const reqNonce = randomBytes(16);
        const ocspReqDer = buildOcspRequest(signerCert, rootCert, {
            hashAlgorithm: 'sha256',
            nonce: reqNonce,
        });
        const parsedReq = decodeDer(ocspReqDer);
        const tbsReq = parsedReq.children[0]!;
        const certId = tbsReq.children[0]!.children[0]!.children[0]!;
        expect(decodeOid(certId.children[0]!.children[0]!)).toBe(OID.SHA256);
        // Verify [2] EXPLICIT requestExtensions contains OID.OCSP_NONCE
        const reqExtCtx = tbsReq.children[1]!;
        expect(reqExtCtx.tagClass).toBe(2);
        expect(reqExtCtx.tagNumber).toBe(2);
        expect(decodeOid(reqExtCtx.children[0]!.children[0]!.children[0]!)).toBe(OID.OCSP_NONCE);

        // Build a BasicOCSPResponse with matching nonce and verify match / mismatch / missing-when-required
        const buildOcspRespWithNonce = (respNonce?: Buffer): Buffer => {
            const nameHash = createHash('sha256').update(rootCert.subjectDer).digest();
            const keyHash = createHash('sha256').update(rootCert.subjectPublicKeyBytes).digest();
            const respCertId = encodeSequence([
                encodeAlgorithmIdentifier(OID.SHA256, null),
                encodeOctetString(nameHash),
                encodeOctetString(keyHash),
                signerCert.serialNumberDer,
            ]);
            const singleResp = encodeSequence([
                respCertId,
                encodeContext(0, Buffer.alloc(0), false), // good [0] IMPLICIT NULL
                encodeGeneralizedTime(now),
            ]);
            const tbsFields: Buffer[] = [
                encodeContext(1, rootCert.subjectDer, true), // byName [1]
                encodeGeneralizedTime(now),
                encodeSequence([singleResp]),
            ];
            if (respNonce) {
                const nonceExt = encodeSequence([
                    encodeOid(OID.OCSP_NONCE),
                    encodeOctetString(encodeOctetString(respNonce)),
                ]);
                tbsFields.push(encodeContext(1, encodeSequence([nonceExt]), true));
            }
            const tbsResp = encodeSequence(tbsFields);
            const sigAlg = encodeAlgorithmIdentifier(OID.SHA256_WITH_RSA);
            const sig = cryptoSign('sha256', tbsResp, pki.rootKeyPem);
            const basic = encodeSequence([tbsResp, sigAlg, encodeBitString(sig)]);
            const respBytes = encodeSequence([encodeOid(OID.OCSP_BASIC), encodeOctetString(basic)]);
            return encodeSequence([encodeTlv(TAG.ENUMERATED, Buffer.from([0])), encodeContext(0, respBytes, true)]);
        };

        const matchingOcsp = buildOcspRespWithNonce(reqNonce);
        const matchRes = verifyOcspForCertificate(matchingOcsp, signerCert, rootCert, {
            expectedNonce: reqNonce,
            requireNonce: true,
        });
        expect(matchRes?.signatureValid).toBe(true);
        expect(matchRes?.status).toBe('good');

        const wrongNonceOcsp = buildOcspRespWithNonce(randomBytes(16));
        const mismatchRes = verifyOcspForCertificate(wrongNonceOcsp, signerCert, rootCert, {
            expectedNonce: reqNonce,
        });
        expect(mismatchRes?.signatureValid).toBe(false);
        expect(mismatchRes?.error).toContain('nonce');

        const noNonceOcsp = buildOcspRespWithNonce();
        const missingReqRes = verifyOcspForCertificate(noNonceOcsp, signerCert, rootCert, {
            expectedNonce: reqNonce,
            requireNonce: true,
        });
        expect(missingReqRes?.signatureValid).toBe(false);
        expect(missingReqRes?.error).toContain('nonce');

        // RFC 8954 §2.1: nonce length outside 1..32 bytes MUST throw CONFIGURATION_ERROR
        expect(() => buildOcspRequest(signerCert, rootCert, { nonce: Buffer.alloc(0) })).toThrow(PadesError);
        expect(() => buildOcspRequest(signerCert, rootCert, { nonce: randomBytes(33) })).toThrow(PadesError);
    });

    it('supports SignerAttributesV2 (certified/signedAssertions), RFC 5280 NameConstraints, Delta CRL + Base CRL, ETSI TS 119 612 Trusted Lists, and /VRI /TS', async () => {
        const { createHash, sign: cryptoSign } = await import('node:crypto');
        const {
            encodeAlgorithmIdentifier,
            encodeBitString,
            encodeContext,
            encodeGeneralizedTime,
            encodeInteger,
            encodeOctetString,
            encodeSequence,
        } = await import('../src/asn1/der.js');
        const { OID } = await import('../src/asn1/oids.js');
        const { parseCertificate } = await import('../src/asn1/x509.js');
        const { parseEtsiTrustedList } = await import('../src/eidas/tsl.js');
        const { verifyCrlForCertificate, verifyCrlSetForCertificate } = await import('../src/revocation/verify.js');

        const rsaSigner = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        // 1. Full SignerAttributesV2: claimedRoles + certifiedAttributesDer + signedAssertionsDer (incl. two-step round-trip)
        const mockAttrCert = encodeContext(0, encodeSequence([encodeInteger(1)]), true);
        const mockSignedAssertion = encodeSequence([encodeOid('1.2.3.4.5'), encodeOctetString(Buffer.from('ok'))]);
        const saPrep = prepareSignature(classicPdf, {
            certificate: pki.rsaSignerCertPem,
            signerAttributes: {
                claimedRoles: ['Director'],
                certifiedAttributesDer: [mockAttrCert],
                signedAssertionsDer: [mockSignedAssertion],
            },
        });
        const saSigVal = await rsaSigner.sign(saPrep.toBeSigned);
        const saPdf = await finalizeSignature(saPrep.preparedPdf, saPrep.state, {
            signatureValue: saSigVal,
            certificateChain: [pki.rootCertPem],
            level: 'B-B',
        });
        const saRes = verifyPdf(saPdf, { trustedCertificates: [pki.rootCertPem] });
        expect(saRes.valid).toBe(true);
        expect(saRes.signatures[0]!.claimedRoles).toEqual(['Director']);
        expect(saRes.signatures[0]!.hasCertifiedAttributes).toBe(true);
        expect(saRes.signatures[0]!.hasSignedAssertions).toBe(true);

        // Non-DER certifiedAttributesDer MUST be rejected
        await expect(
            signPdf(classicPdf, {
                signer: rsaSigner,
                level: 'B-B',
                signerAttributes: { certifiedAttributesDer: [Buffer.from([0xff, 0x01])] },
            }),
        ).rejects.toSatisfy((err: unknown) => err instanceof PadesError && err.code === 'CONFIGURATION_ERROR');

        // 2. RFC 5280 NameConstraints (critical): permitted + excluded DNS subtrees
        const ncCaKey = join(pki.dir, 'nc-ca.key');
        const ncCaCsr = join(pki.dir, 'nc-ca.csr');
        const ncCaCrt = join(pki.dir, 'nc-ca.crt');
        const ncCnf = join(pki.dir, 'nc.cnf');
        writeFileSync(
            ncCnf,
            `[v3_nc_ca]
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
nameConstraints = critical, permitted;DNS:.allowed.example, excluded;DNS:blocked.allowed.example

[v3_leaf_ok]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
subjectAltName = DNS:ok.allowed.example

[v3_leaf_excl]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
subjectAltName = DNS:blocked.allowed.example

[v3_leaf_out]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
subjectAltName = DNS:evil.other.com
`,
        );
        execFileSync('openssl', ['genrsa', '-out', ncCaKey, '2048'], { stdio: 'pipe' });
        execFileSync('openssl', ['req', '-new', '-key', ncCaKey, '-subj', '/CN=NC Intermediate CA', '-out', ncCaCsr], {
            stdio: 'pipe',
        });
        execFileSync(
            'openssl',
            [
                'x509',
                '-req',
                '-in',
                ncCaCsr,
                '-CA',
                join(pki.dir, 'root.crt'),
                '-CAkey',
                join(pki.dir, 'root.key'),
                '-CAcreateserial',
                '-days',
                '365',
                '-extfile',
                ncCnf,
                '-extensions',
                'v3_nc_ca',
                '-out',
                ncCaCrt,
            ],
            { stdio: 'pipe' },
        );
        const ncCaCertPem = readFileSync(ncCaCrt, 'utf8');

        const issueLeaf = (name: string, ext: string): { certPem: string; keyPem: string } => {
            const k = join(pki.dir, `${name}.key`);
            const r = join(pki.dir, `${name}.csr`);
            const c = join(pki.dir, `${name}.crt`);
            execFileSync('openssl', ['genrsa', '-out', k, '2048'], { stdio: 'pipe' });
            execFileSync('openssl', ['req', '-new', '-key', k, '-subj', `/CN=${name}`, '-out', r], { stdio: 'pipe' });
            execFileSync(
                'openssl',
                [
                    'x509',
                    '-req',
                    '-in',
                    r,
                    '-CA',
                    ncCaCrt,
                    '-CAkey',
                    ncCaKey,
                    '-CAcreateserial',
                    '-days',
                    '365',
                    '-extfile',
                    ncCnf,
                    '-extensions',
                    ext,
                    '-out',
                    c,
                ],
                { stdio: 'pipe' },
            );
            return { certPem: readFileSync(c, 'utf8'), keyPem: readFileSync(k, 'utf8') };
        };

        const okLeaf = issueLeaf('nc-ok', 'v3_leaf_ok');
        const exclLeaf = issueLeaf('nc-excl', 'v3_leaf_excl');
        const outLeaf = issueLeaf('nc-out', 'v3_leaf_out');

        const okNcPdf = await signPdf(classicPdf, {
            signer: createAsyncTestSigner({ ...okLeaf, chainPems: [ncCaCertPem, pki.rootCertPem] }),
            level: 'B-B',
        });
        expect(verifyPdf(okNcPdf, { trustedCertificates: [pki.rootCertPem] }).status).toBe('TOTAL_PASSED');

        const exclNcPdf = await signPdf(classicPdf, {
            signer: createAsyncTestSigner({ ...exclLeaf, chainPems: [ncCaCertPem, pki.rootCertPem] }),
            level: 'B-B',
        });
        expect(verifyPdf(exclNcPdf, { trustedCertificates: [pki.rootCertPem] }).valid).toBe(false);

        const outNcPdf = await signPdf(classicPdf, {
            signer: createAsyncTestSigner({ ...outLeaf, chainPems: [ncCaCertPem, pki.rootCertPem] }),
            level: 'B-B',
        });
        expect(verifyPdf(outNcPdf, { trustedCertificates: [pki.rootCertPem] }).valid).toBe(false);

        // 3. RFC 5280 §5.2.4 Base CRL + Delta CRL (revocation + removeFromCRL + fail-closed standalone delta)
        const rootCert = parseCertificate(pki.rootCertPem);
        const signerCert = parseCertificate(pki.rsaSignerCertPem);
        const t1 = new Date(Date.now() - 60_000);
        const t2 = new Date();
        const tNext = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
        const sigAlg = encodeAlgorithmIdentifier(OID.SHA256_WITH_RSA);

        const buildCrl = (opts: {
            crlNum: number;
            deltaBase?: number;
            thisUpdate: Date;
            revokedReasonCode?: number;
        }): Buffer => {
            const fields: Buffer[] = [
                encodeInteger(1),
                sigAlg,
                rootCert.subjectDer,
                encodeGeneralizedTime(opts.thisUpdate),
                encodeGeneralizedTime(tNext),
            ];
            if (opts.revokedReasonCode !== undefined) {
                const reasonExt = encodeSequence([
                    encodeOid(OID.CRL_REASON),
                    encodeOctetString(encodeTlv(TAG.ENUMERATED, Buffer.from([opts.revokedReasonCode]))),
                ]);
                fields.push(
                    encodeSequence([
                        encodeSequence([
                            signerCert.serialNumberDer,
                            encodeGeneralizedTime(opts.thisUpdate),
                            encodeSequence([reasonExt]),
                        ]),
                    ]),
                );
            }
            const exts: Buffer[] = [
                encodeSequence([encodeOid(OID.CRL_NUMBER), encodeOctetString(encodeInteger(opts.crlNum))]),
            ];
            if (opts.deltaBase !== undefined) {
                exts.push(
                    encodeSequence([
                        encodeOid(OID.DELTA_CRL_INDICATOR),
                        encodeOctetString(encodeInteger(opts.deltaBase)),
                    ]),
                );
            }
            fields.push(encodeContext(0, encodeSequence(exts), true));
            const tbs = encodeSequence(fields);
            const sig = cryptoSign('sha256', tbs, pki.rootKeyPem);
            return encodeSequence([tbs, sigAlg, encodeBitString(sig)]);
        };

        const baseGoodCrl = buildCrl({ crlNum: 10, thisUpdate: t1 });
        const deltaRevokedCrl = buildCrl({ crlNum: 11, deltaBase: 10, thisUpdate: t2, revokedReasonCode: 1 });
        const baseHoldCrl = buildCrl({ crlNum: 10, thisUpdate: t1, revokedReasonCode: 6 }); // certificateHold
        const deltaRemoveCrl = buildCrl({ crlNum: 11, deltaBase: 10, thisUpdate: t2, revokedReasonCode: 8 }); // removeFromCRL

        // Standalone delta CRL MUST return unknown (fail-closed)
        expect(verifyCrlForCertificate(deltaRevokedCrl, signerCert, rootCert)?.status).toBe('unknown');

        // Base (good) + Delta (revoked) -> revoked
        const combinedRevoked = verifyCrlSetForCertificate([baseGoodCrl, deltaRevokedCrl], signerCert, rootCert);
        expect(combinedRevoked.some((r) => r.status === 'revoked' && r.revocationReason === 'keyCompromise')).toBe(
            true,
        );

        // Base (certificateHold) + Delta (removeFromCRL) -> good
        const combinedUnheld = verifyCrlSetForCertificate([baseHoldCrl, deltaRemoveCrl], signerCert, rootCert);
        const freshestUnheld = [...combinedUnheld].sort(
            (a, b) => (b.thisUpdate?.getTime() ?? 0) - (a.thisUpdate?.getTime() ?? 0),
        )[0];
        expect(freshestUnheld?.status).toBe('good');

        // Delta with deltaCRLIndicator > base.cRLNumber MUST be ignored (base remains good)
        const mismatchDeltaCrl = buildCrl({ crlNum: 20, deltaBase: 15, thisUpdate: t2, revokedReasonCode: 1 });
        const ignoredDelta = verifyCrlSetForCertificate([baseGoodCrl, mismatchDeltaCrl], signerCert, rootCert);
        expect(ignoredDelta.every((r) => r.status === 'good')).toBe(true);

        // removeFromCRL on a base revoked for keyCompromise MUST remain revoked
        const baseCompromiseCrl = buildCrl({ crlNum: 10, thisUpdate: t1, revokedReasonCode: 1 });
        const stayRevoked = verifyCrlSetForCertificate([baseCompromiseCrl, deltaRemoveCrl], signerCert, rootCert);
        expect(stayRevoked.every((r) => r.status === 'revoked')).toBe(true);

        // CRL with IDP [0] distributionPoint.fullName: accepted iff URI matches cert CDP (RFC 5280 §6.3.3(b)(2)(i))
        const buildIdpCrl = (uri: string): Buffer => {
            const fullName = encodeContext(0, encodeContext(6, Buffer.from(uri, 'ascii'), false), true);
            const idpVal = encodeSequence([encodeContext(0, fullName, true)]);
            const exts = encodeSequence([
                encodeSequence([encodeOid(OID.ISSUING_DISTRIBUTION_POINT), encodeOctetString(idpVal)]),
            ]);
            const tbs = encodeSequence([
                encodeInteger(1),
                sigAlg,
                rootCert.subjectDer,
                encodeGeneralizedTime(t2),
                encodeGeneralizedTime(tNext),
                encodeContext(0, exts, true),
            ]);
            return encodeSequence([tbs, sigAlg, encodeBitString(cryptoSign('sha256', tbs, pki.rootKeyPem))]);
        };
        const certWithCdp = { ...signerCert, crlUrls: ['http://crl.example.org/ca.crl'] };
        expect(verifyCrlForCertificate(buildIdpCrl('http://crl.example.org/ca.crl'), certWithCdp, rootCert)?.status).toBe(
            'good',
        );
        expect(verifyCrlForCertificate(buildIdpCrl('http://crl.other.org/other.crl'), certWithCdp, rootCert)?.status).toBe(
            'unknown',
        );

        // End-to-end verifyPdf with Base (good) + Delta (revoked) in /DSS -> revoked
        const bbForDelta = await signPdf(classicPdf, { signer: rsaSigner, level: 'B-B' });
        const ltvWithDelta = await addLtv(bbForDelta, {
            revocationProvider: {
                async collectValidationData(certs) {
                    return { certs: [...certs, pki.rootCertDer], ocsps: [], crls: [baseGoodCrl, deltaRevokedCrl] };
                },
            },
        });
        const deltaVerifyRes = verifyPdf(ltvWithDelta, { trustedCertificates: [pki.rootCertPem] });
        expect(deltaVerifyRes.valid).toBe(false);
        expect(deltaVerifyRes.signatures[0]!.revocationStatus).toBe('revoked');

        // 4. ETSI TS 119 612 EU Trusted Lists (parseEtsiTrustedList & verifyPdf trustedLists)
        const rootB64 = pki.rootCertDer.toString('base64');
        const buildTslXml = (opts: {
            serviceType?: string;
            statusSuffix: string;
            qualifierUri?: string;
            forESig?: boolean;
            forESeal?: boolean;
            startingTime?: string;
            historyXml?: string;
            commentInjection?: string;
        }): string => `<?xml version="1.0" encoding="UTF-8"?>
<tsl:TrustServiceStatusList xmlns:tsl="http://uri.etsi.org/02231/v2#">
  <tsl:SchemeInformation>
    <tsl:TSLSequenceNumber>42</tsl:TSLSequenceNumber>
    <tsl:SchemeTerritory>IT</tsl:SchemeTerritory>
  </tsl:SchemeInformation>
  <tsl:TrustServiceProviderList>
    <tsl:TrustServiceProvider>
      <tsl:TSPServices>
        <tsl:TSPService>
          <tsl:ServiceInformation>
            ${opts.commentInjection ?? ''}
            <tsl:ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/${opts.serviceType ?? 'CA/QC'}</tsl:ServiceTypeIdentifier>
            <tsl:ServiceDigitalIdentity>
              <tsl:DigitalId><tsl:X509Certificate>${rootB64}</tsl:X509Certificate></tsl:DigitalId>
            </tsl:ServiceDigitalIdentity>
            <tsl:ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/${opts.statusSuffix}</tsl:ServiceStatus>
            ${opts.startingTime ? `<tsl:StatusStartingTime>${opts.startingTime}</tsl:StatusStartingTime>` : ''}
            <tsl:ServiceInformationExtensions>
              ${opts.forESig ? '<tsl:Extension><tsl:AdditionalServiceInformation><tsl:URI>http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSignatures</tsl:URI></tsl:AdditionalServiceInformation></tsl:Extension>' : ''}
              ${opts.forESeal ? '<tsl:Extension><tsl:AdditionalServiceInformation><tsl:URI>http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSeals</tsl:URI></tsl:AdditionalServiceInformation></tsl:Extension>' : ''}
              ${opts.qualifierUri ? `<tsl:Extension><Qualifications><QualificationElement><Qualifiers><Qualifier uri="${opts.qualifierUri}"/></Qualifiers><CriteriaList assert="all"/></QualificationElement></Qualifications></tsl:Extension>` : ''}
            </tsl:ServiceInformationExtensions>
          </tsl:ServiceInformation>
          ${opts.historyXml ?? ''}
        </tsl:TSPService>
      </tsl:TSPServices>
    </tsl:TrustServiceProvider>
  </tsl:TrustServiceProviderList>
</tsl:TrustServiceStatusList>`;

        const grantedTsl = parseEtsiTrustedList(
            buildTslXml({
                statusSuffix: 'granted',
                qualifierUri: 'http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCWithQSCD',
                forESig: true,
                forESeal: true,
            }),
        );
        expect(grantedTsl.schemeTerritory).toBe('IT');
        expect(grantedTsl.sequenceNumber).toBe(42);
        expect(grantedTsl.services[0]!.isGranted).toBe(true);
        expect(grantedTsl.services[0]!.isQualifiedCa).toBe(true);

        // Issue a QCStatements qualified certificate (QcCompliance + QcSSCD + QcType esign) and a QSeal (eseal)
        const issueQcCert = (name: string, qcTypeOid: string): { certPem: string; keyPem: string } => {
            const k = join(pki.dir, `${name}.key`);
            const r = join(pki.dir, `${name}.csr`);
            const c = join(pki.dir, `${name}.crt`);
            const f = join(pki.dir, `${name}.cnf`);
            const qcExtDer = encodeSequence([
                encodeSequence([encodeOid(OID.ETSI_QCS_COMPLIANCE)]),
                encodeSequence([encodeOid(OID.ETSI_QCS_SSCD)]),
                encodeSequence([encodeOid(OID.ETSI_QCS_TYPE), encodeSequence([encodeOid(qcTypeOid)])]),
            ]);
            writeFileSync(
                f,
                `[v3_qc]
basicConstraints = critical, CA:false
keyUsage = critical, nonRepudiation
1.3.6.1.5.5.7.1.3 = DER:${qcExtDer.toString('hex').toUpperCase()}
`,
            );
            execFileSync('openssl', ['genrsa', '-out', k, '2048'], { stdio: 'pipe' });
            execFileSync('openssl', ['req', '-new', '-key', k, '-subj', `/CN=${name}`, '-out', r], { stdio: 'pipe' });
            execFileSync(
                'openssl',
                [
                    'x509',
                    '-req',
                    '-in',
                    r,
                    '-CA',
                    join(pki.dir, 'root.crt'),
                    '-CAkey',
                    join(pki.dir, 'root.key'),
                    '-CAcreateserial',
                    '-days',
                    '365',
                    '-extfile',
                    f,
                    '-extensions',
                    'v3_qc',
                    '-out',
                    c,
                ],
                { stdio: 'pipe' },
            );
            return { certPem: readFileSync(c, 'utf8'), keyPem: readFileSync(k, 'utf8') };
        };

        const qcEsign = issueQcCert('qc-esign', OID.ETSI_QCT_ESIGN);
        const qcEseal = issueQcCert('qc-eseal', OID.ETSI_QCT_ESEAL);

        const qcPdf = await signPdf(classicPdf, {
            signer: createAsyncTestSigner({ ...qcEsign, chainPems: [pki.rootCertPem] }),
            level: 'B-B',
        });
        const qsealPdf = await signPdf(classicPdf, {
            signer: createAsyncTestSigner({ ...qcEseal, chainPems: [pki.rootCertPem] }),
            level: 'B-B',
        });

        // Trusted via TSL alone -> TOTAL_PASSED + QES for esign, QSeal for eseal (NOT corrupted to QES!)
        const tslQesRes = verifyPdf(qcPdf, { trustedLists: [grantedTsl] });
        expect(tslQesRes.status).toBe('TOTAL_PASSED');
        expect(tslQesRes.signatures[0]!.signerCertificate?.eidasQualification).toBe('QES');

        const tslQsealRes = verifyPdf(qsealPdf, { trustedLists: [grantedTsl] });
        expect(tslQsealRes.status).toBe('TOTAL_PASSED');
        expect(tslQsealRes.signatures[0]!.signerCertificate?.eidasQualification).toBe('QSeal');

        // TSL with QCNoQSCD qualifier MUST downgrade QES -> AdES-QC
        const noQscdTslXml = buildTslXml({
            statusSuffix: 'granted',
            qualifierUri: 'http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCNoQSCD',
        });
        const tslDowngradeRes = verifyPdf(qcPdf, { trustedLists: [noQscdTslXml] });
        expect(tslDowngradeRes.status).toBe('TOTAL_PASSED');
        expect(tslDowngradeRes.signatures[0]!.signerCertificate?.eidasQualification).toBe('AdES-QC');

        // TSL with NotQualified MUST downgrade QES -> AdES
        const notQualTslXml = buildTslXml({
            statusSuffix: 'granted',
            qualifierUri: 'http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/NotQualified',
        });
        expect(verifyPdf(qcPdf, { trustedLists: [notQualTslXml] }).signatures[0]!.signerCertificate?.eidasQualification).toBe(
            'AdES',
        );

        // TSL downgrade rule with unsupported <KeyUsage> criteria MUST fail closed (AdES, not QES)
        const unsupportedCriteriaDowngradeTsl = buildTslXml({
            statusSuffix: 'granted',
        }).replace(
            '</tsl:ServiceInformationExtensions>',
            `<tsl:Extension><Qualifications><QualificationElement>
              <Qualifiers><Qualifier uri="http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/NotQualified"/></Qualifiers>
              <CriteriaList assert="all"><KeyUsage><KeyUsageBit name="nonRepudiation">false</KeyUsageBit></KeyUsage></CriteriaList>
            </QualificationElement></Qualifications></tsl:Extension></tsl:ServiceInformationExtensions>`,
        );
        expect(
            verifyPdf(qcPdf, { trustedLists: [unsupportedCriteriaDowngradeTsl] }).signatures[0]!.signerCertificate
                ?.eidasQualification,
        ).toBe('AdES');

        // Withdrawn TSL service (even with spoofed XML comment) MUST NOT be trusted at current date
        const withdrawnTslXml = buildTslXml({
            statusSuffix: 'withdrawn',
            startingTime: new Date(Date.now() - 1000).toISOString(),
            commentInjection: '<!-- <tsl:ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</tsl:ServiceStatus> -->',
            historyXml: `<tsl:ServiceHistory><tsl:ServiceHistoryInstance>
              <tsl:ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</tsl:ServiceStatus>
              <tsl:StatusStartingTime>2020-01-01T00:00:00Z</tsl:StatusStartingTime>
            </tsl:ServiceHistoryInstance></tsl:ServiceHistory>`,
        });
        expect(verifyPdf(qcPdf, { trustedLists: [withdrawnTslXml] }).valid).toBe(false);
        // Historical validationDate when service WAS granted -> trusted!
        const historicalDate = new Date(Date.now() - 5 * 60 * 1000);
        expect(
            verifyPdf(qcPdf, {
                trustedLists: [withdrawnTslXml],
                validationDate: historicalDate,
                allowExpiredCertificates: true,
            }).valid,
        ).toBe(true);

        // Role separation: TSA/QTST service MUST NOT act as signer CA trust anchor
        const tsaOnlyTslXml = buildTslXml({ serviceType: 'TSA/QTST', statusSuffix: 'granted' });
        expect(verifyPdf(qcPdf, { trustedLists: [tsaOnlyTslXml] }).valid).toBe(false);

        // 5. /VRI /TS optional handling: garbage /VRI /TS in DSS update produces a warning without invalidating a valid B-B signature
        const { extractDssInfo } = await import('../src/pdf/parser.js');
        const bbForVri = await signPdf(classicPdf, { signer: rsaSigner, level: 'B-B' });
        const bbWithLtv = await addLtv(bbForVri, { revocationProvider });
        const vriDoc = parsePdfDocument(bbWithLtv);
        const vriDss = extractDssInfo(vriDoc);
        expect(vriDss.vriKeys.length).toBeGreaterThan(0);
        // Inject a /TS reference pointing to a non-timestamp stream into the existing VRI entry via string replacement on the tail
        const vriEntryRef = parseRef(extractDictEntry(vriDss.vriDictRaw!, vriDss.vriKeys[0]!) ?? '');
        expect(vriEntryRef).toBeDefined();
        const certStreamRef = vriDss.certsRefs[0]!;
        const vriObjMarker = Buffer.from(`${vriEntryRef!.objNum} 0 obj\n`, 'latin1');
        const vriPos = bbWithLtv.lastIndexOf(vriObjMarker);
        const tuIdx = bbWithLtv.indexOf(Buffer.from('/TU ', 'latin1'), vriPos);
        // Append a proper incremental update that updates only the VRI entry object with /TS
        const origTailDoc = parsePdfDocument(bbWithLtv);
        const origVriBody = bbWithLtv
            .subarray(vriPos + vriObjMarker.length, bbWithLtv.indexOf(Buffer.from('\nendobj', 'latin1'), tuIdx))
            .toString('latin1');
        const updatedVriBody = setDictEntry(
            origVriBody.replace(/\/TU\s*\([^)]*\)/, '/Type /VRI'), 'TS', `${certStreamRef.objNum} 0 R`,
        );
        const newObjOffset = bbWithLtv.length + 1;
        const incBody = `\n${vriEntryRef!.objNum} 0 obj\n${updatedVriBody}\nendobj\n`;
        const xrefOff = bbWithLtv.length + incBody.length;
        const incTail =
            incBody +
            `xref\n${vriEntryRef!.objNum} 1\n${String(newObjOffset).padStart(10, '0')} 00000 n \n` +
            `trailer\n<<\n/Size ${origTailDoc.maxObjNum + 1}\n/Root ${origTailDoc.rootRef.objNum} 0 R\n/Prev ${origTailDoc.lastStartXref}\n>>\nstartxref\n${xrefOff}\n%%EOF\n`;
        const pdfWithBadVriTs = Buffer.concat([bbWithLtv, Buffer.from(incTail, 'latin1')]);
        const badVriTsRes = verifyPdf(pdfWithBadVriTs, { trustedCertificates: [pki.rootCertPem] });
        expect(badVriTsRes.valid).toBe(true);
        expect(badVriTsRes.signatures[0]!.detectedLevel).toBe('B-B');
        expect(badVriTsRes.signatures[0]!.warnings.some((w) => w.includes('Optional /VRI /TS ignored'))).toBe(true);
        const refreshed = parsePdfDocument(await addLtv(pdfWithBadVriTs, { revocationProvider }));
        const vri = extractDssInfo(refreshed);
        const entry = resolveValue(refreshed, extractDictEntry(vri.vriDictRaw!, vriDss.vriKeys[0]!))!;
        expect(extractDictEntry(entry, 'TS')).toBe(`${certStreamRef.objNum} 0 R`);
        expect(extractDictEntry(entry, 'Type')).toBe('/VRI');
        expect(extractDictEntry(entry, 'TU')).toBeUndefined();
        const nullObj = origTailDoc.maxObjNum + 1;
        const nullBody = `\n${nullObj} 0 obj\n% optional timestamp\nnull % absent\nendobj\n`;
        const nullVri = updatedVriBody.replace(`/TS ${certStreamRef.objNum} 0 R`, `/TS ${nullObj}\x000 R`);
        const vriBody = `${vriEntryRef!.objNum} 0 obj\n${nullVri}\nendobj\n`;
        const nullTail = nullBody + vriBody +
            `xref\n${vriEntryRef!.objNum} 1\n${String(bbWithLtv.length + nullBody.length).padStart(10, '0')} 00000 n \n` +
            `${nullObj} 1\n${String(newObjOffset).padStart(10, '0')} 00000 n \n` +
            `trailer\n<< /Size ${nullObj + 1} /Root ${origTailDoc.rootRef.objNum} 0 R /Prev ${origTailDoc.lastStartXref} >>\n` +
            `startxref\n${bbWithLtv.length + nullBody.length + vriBody.length}\n%%EOF\n`;
        const nullTs = Buffer.concat([bbWithLtv, Buffer.from(nullTail, 'latin1')]);
        const fallback = parsePdfDocument(await addLtv(nullTs, { revocationProvider }));
        const fallbackEntry = resolveValue(fallback, extractDictEntry(extractDssInfo(fallback).vriDictRaw!, vriDss.vriKeys[0]!))!;
        expect(extractDictEntry(fallbackEntry, 'TU')).toBeDefined();
        expect(extractDictEntry(fallbackEntry, 'TS')).toBeUndefined();
    });

    it('provides ready-to-use createPemSigner (RSA, RSA-PSS, ECDSA, encrypted key, mismatch guard) and ETSI TS 119 102-2 XML validation report', async () => {
        const { createPemSigner, formatValidationReportXml, ETSI_VALIDATION_REPORT_NS } = await import(
            '../src/index.js'
        );

        // 1. RSA PKCS#1 v1.5 + RSA-PSS + ECDSA via createPemSigner
        const rsaPemSigner = createPemSigner({
            certificate: pki.rsaSignerCertPem,
            privateKey: pki.rsaSignerKeyPem,
            certificateChain: [pki.rootCertPem],
        });
        const signedRsa = await signPdf(classicPdf, {
            signer: rsaPemSigner,
            level: 'B-T',
            tsa,
            fieldName: 'Sig_<Test>&"1"',
        });
        const rsaReport = verifyPdf(signedRsa, { trustedCertificates: [pki.rootCertPem] });
        expect(rsaReport.status).toBe('TOTAL_PASSED');

        const pssPemSigner = createPemSigner({
            certificate: pki.rsaSignerCertPem,
            privateKey: pki.rsaSignerKeyPem,
            certificateChain: [pki.rootCertPem],
            signatureAlgorithm: 'rsa-pss',
        });
        const signedPss = await signPdf(classicPdf, { signer: pssPemSigner, level: 'B-B' });
        expect(verifyPdf(signedPss, { trustedCertificates: [pki.rootCertPem] }).status).toBe('TOTAL_PASSED');

        const ecPemSigner = createPemSigner({
            certificate: pki.ecSignerCertPem,
            privateKey: pki.ecSignerKeyPem,
            certificateChain: [pki.rootCertPem],
        });
        const signedEc = await signPdf(classicPdf, { signer: ecPemSigner, level: 'B-B' });
        expect(verifyPdf(signedEc, { trustedCertificates: [pki.rootCertPem] }).status).toBe('TOTAL_PASSED');

        // Encrypted PEM private key with passphrase
        const encKeyPath = join(pki.dir, 'rsa-enc.key');
        execFileSync(
            'openssl',
            ['pkcs8', '-topk8', '-in', join(pki.dir, 'rsa.key'), '-out', encKeyPath, '-passout', 'pass:s3cr3t!'],
            { stdio: 'pipe' },
        );
        const encPemSigner = createPemSigner({
            certificate: pki.rsaSignerCertPem,
            privateKey: readFileSync(encKeyPath, 'utf8'),
            passphrase: 's3cr3t!',
            certificateChain: [pki.rootCertPem],
        });
        const signedEnc = await signPdf(classicPdf, { signer: encPemSigner, level: 'B-B' });
        expect(verifyPdf(signedEnc, { trustedCertificates: [pki.rootCertPem] }).status).toBe('TOTAL_PASSED');

        // Fail-fast on mismatched privateKey vs certificate
        expect(() =>
            createPemSigner({
                certificate: pki.rsaSignerCertPem,
                privateKey: pki.ecSignerKeyPem,
            }),
        ).toThrow(PadesError);

        // 2. ETSI TS 119 102-2 XML Validation Report (TOTAL_PASSED + XML escaping + INDETERMINATE)
        const xmlPassed = formatValidationReportXml(rsaReport, {
            documentName: 'invoice_<2026>&"final".pdf',
            validationTime: new Date('2026-12-14T12:00:00.000Z'),
        });
        expect(xmlPassed).toContain(`xmlns:vr="${ETSI_VALIDATION_REPORT_NS}"`);
        expect(xmlPassed).toContain('urn:etsi:019102:mainindication:total-passed');
        expect(xmlPassed).toContain('<vr:ValidationTime>2026-12-14T12:00:00.000Z</vr:ValidationTime>');
        expect(xmlPassed).toContain('<vr:BestSignatureTime>');
        // Confirm XML special characters in fieldName & documentName are escaped (no raw `<Test>` or `<2026>`)
        expect(xmlPassed).toContain('Sig_&lt;Test&gt;&amp;&quot;1&quot;');
        expect(xmlPassed).toContain('invoice_&lt;2026&gt;&amp;&quot;final&quot;.pdf');

        const untrustedReport = verifyPdf(signedRsa);
        const xmlIndeterminate = formatValidationReportXml(untrustedReport);
        expect(xmlIndeterminate).toContain('urn:etsi:019102:mainindication:indeterminate');
        expect(xmlIndeterminate).toContain('urn:etsi:019102:subindication:NO_CERTIFICATE_CHAIN_FOUND');
        // BestSignatureTime is mandatory in ETSI TS 119 102-2 even without POE, and ReportData uses <vr:Type>/<vr:Value>
        expect(xmlIndeterminate).toContain('<vr:BestSignatureTime>');
        expect(xmlIndeterminate).toContain('<vr:Type>urn:node-pades:validation:error</vr:Type>');
        expect(xmlIndeterminate).toContain('<vr:Value>');
        expect(xmlIndeterminate.indexOf('<vr:ValidationTimeInfo>')).toBeLessThan(
            xmlIndeterminate.indexOf('<vr:SignatureValidationStatus>'),
        );

        // Zero-signature PDF emits a valid TOTAL_FAILED / FORMAT_FAILURE report
        const emptyXml = formatValidationReportXml(verifyPdf(classicPdf));
        expect(emptyXml).toContain('<vr:SignatureValidationReport>');
        expect(emptyXml).toContain('urn:etsi:019102:mainindication:total-failed');
        expect(emptyXml).toContain('urn:etsi:019102:subindication:FORMAT_FAILURE');

        // Two-step RSA-PSS with custom pssSaltLength=20 decoded from signatureAlgorithmParamsDer
        const pss20Prep = prepareSignature(classicPdf, {
            certificate: pki.rsaSignerCertPem,
            signatureAlgorithm: 'rsa-pss',
            pssSaltLength: 20,
        });
        const pss20Sig = await pssPemSigner.sign(pss20Prep.toBeSigned);
        const pss20Pdf = await finalizeSignature(pss20Prep.preparedPdf, pss20Prep.state, {
            signatureValue: pss20Sig,
            certificateChain: [pki.rootCertPem],
            level: 'B-B',
        });
        expect(verifyPdf(pss20Pdf, { trustedCertificates: [pki.rootCertPem] }).status).toBe('TOTAL_PASSED');
    });
});
