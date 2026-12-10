import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { deflateSync } from 'node:zlib';
import { PDFDocument, StandardFonts } from 'pdf-lib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
    addDocTimestamp,
    addLtv,
    signPdf,
    verifyPdf,
    verifyTimestampToken,
    type RevocationProvider,
    type TsaClient,
} from '../src/index.js';
import { extractSignedBytes } from '../src/pdf/incremental.js';
import { extractExistingSignatures, parsePdfDocument } from '../src/pdf/parser.js';
import {
    createAsyncTestSigner,
    createClassicPdf,
    createMockRevocationProvider,
    createMockTsaClient,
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
    });

    it('verifies cryptographically signed BasicOCSPResponse (good & revoked) from /DSS', async () => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });

        const goodOcsp = createSignedOcspResponse(pki, pki.rsaSignerCertPem, 'good');
        const goodPdf = await signPdf(classicPdf, {
            signer,
            level: 'B-LT',
            tsa,
            revocationProvider: {
                async collectValidationData(certs) {
                    return { certs: [...certs, pki.rootCertDer], ocsps: [goodOcsp], crls: [] };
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
                    return { certs: [...certs, pki.rootCertDer], ocsps: [revokedOcsp], crls: [] };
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
});

/** Builds a valid 2x2 RGBA 8-bit PNG in memory for visible signature image testing. */
function createTinyRgbaPng(): Buffer {
    const crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
        let c = n;
        for (let k = 0; k < 8; k++) {
            c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
        }
        crcTable[n] = c >>> 0;
    }
    const crc32 = (buf: Buffer): number => {
        let c = 0xffffffff;
        for (let i = 0; i < buf.length; i++) {
            c = crcTable[(c ^ buf[i]!) & 0xff]! ^ (c >>> 8);
        }
        return (c ^ 0xffffffff) >>> 0;
    };
    const chunk = (type: string, data: Buffer): Buffer => {
        const typeBuf = Buffer.from(type, 'ascii');
        const lenBuf = Buffer.alloc(4);
        lenBuf.writeUInt32BE(data.length, 0);
        const crcBuf = Buffer.alloc(4);
        crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
        return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
    };

    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(2, 0); // width = 2
    ihdr.writeUInt32BE(2, 4); // height = 2
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // color type RGBA

    // 2 rows, each with filter byte 0 + 2 RGBA pixels (8 bytes)
    const raw = Buffer.from([
        0, 0, 102, 204, 255, 0, 102, 204, 255,
        0, 0, 102, 204, 200, 0, 102, 204, 200,
    ]);
    const idat = deflateSync(raw);

    return Buffer.concat([
        Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
        chunk('IHDR', ihdr),
        chunk('IDAT', idat),
        chunk('IEND', Buffer.alloc(0)),
    ]);
}
