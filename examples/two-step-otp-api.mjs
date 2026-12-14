/**
 * Recipe: Stateless Two-Step Remote Signing (OTP / CSC API v2 SCAL2 / Microservices)
 *
 * Shows how to split PAdES signing across two independent HTTP requests:
 *   1. POST /sign/prepare  -> prepareSignature() -> save preparedPdf + JSON state
 *   2. POST /sign/finalize -> finalizeSignature() -> inject remote signature + B-LTA
 *
 * Run: npm run build && node examples/two-step-otp-api.mjs
 */
import { createSign, generateKeyPairSync } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
    prepareSignature,
    finalizeSignature,
    verifyPdf,
    formatValidationReportXml,
} from '../dist/index.js';

// Demo self-signed certificate (in production, fetch from your QTSP / CSC credentials/info)
const dir = mkdtempSync(join(tmpdir(), 'node-pades-recipe-'));
try {
    const keyPath = join(dir, 'signer.key');
    const crtPath = join(dir, 'signer.crt');
    execFileSync('openssl', [
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', keyPath, '-out', crtPath, '-days', '365',
        '-subj', '/CN=Remote OTP Signer',
    ], { stdio: 'pipe' });
    const certPem = readFileSync(crtPath, 'utf8');
    const keyPem = readFileSync(keyPath, 'utf8');

    const objects = [
        '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
        '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
        '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>\nendobj\n',
    ];
    let pdfStr = '%PDF-1.7\n';
    const offsets = [0];
    for (const obj of objects) {
        offsets.push(Buffer.byteLength(pdfStr, 'latin1'));
        pdfStr += obj;
    }
    const xrefOffset = Buffer.byteLength(pdfStr, 'latin1');
    pdfStr += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
    for (let i = 1; i <= objects.length; i++) {
        pdfStr += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
    }
    pdfStr += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
    const minimalPdf = Buffer.from(pdfStr, 'latin1');

    // --- Phase 1: POST /sign/prepare ---
    const { preparedPdf, state, toBeSigned } = prepareSignature(minimalPdf, {
        certificate: certPem,
        reason: 'Remote OTP approval',
        location: 'Milan, IT',
    });

    // Persist `preparedPdf` in object storage & `serializedState` in Redis/SQL
    const serializedState = JSON.stringify(state);
    console.log('Phase 1 prepared. Hash to authorize via OTP/CSC:', toBeSigned.digest.toString('base64'));

    // --- Remote HSM / QTSP signs after user OTP approval ---
    const remoteSignature = createSign('sha256').update(toBeSigned.signedAttrsDer).sign(keyPem);

    // --- Phase 2: POST /sign/finalize (on any stateless worker) ---
    const restoredState = JSON.parse(serializedState);
    const signedPdf = await finalizeSignature(preparedPdf, restoredState, {
        signatureValue: remoteSignature,
        level: 'B-B',
    });

    const verification = verifyPdf(signedPdf, { trustedCertificates: [certPem] });
    console.log('Phase 2 verified:', verification.status, verification.overallLevel);
    console.log('\nETSI TS 119 102-2 XML Validation Report:\n' + formatValidationReportXml(verification, {
        documentName: 'contract.pdf',
    }));
} finally {
    rmSync(dir, { recursive: true, force: true });
}
