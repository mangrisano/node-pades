import { execFileSync, spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { signPdf, type PadesLevel } from '../src/index.js';
import { extractSignedBytes } from '../src/pdf/incremental.js';
import { extractExistingSignatures, parsePdfDocument } from '../src/pdf/parser.js';
import {
    createAsyncTestSigner,
    createClassicPdf,
    createMockRevocationProvider,
    createMockTsaClient,
    createTestPki,
    type TestPki,
} from './helpers/pki.js';

const conformanceLevels: { level: PadesLevel; signatureCount: number }[] = [
    { level: 'B-B', signatureCount: 1 },
    { level: 'B-T', signatureCount: 1 },
    { level: 'B-LT', signatureCount: 1 },
    { level: 'B-LTA', signatureCount: 2 },
];

describe('Poppler interoperability', () => {
    let pki: TestPki;

    beforeAll(() => {
        pki = createTestPki();
    });

    afterAll(() => {
        pki?.cleanup();
    });

    it.each(conformanceLevels)('validates a PAdES $level signature with pdfsig', async ({ level, signatureCount }) => {
        const signer = createAsyncTestSigner({
            certPem: pki.rsaSignerCertPem,
            keyPem: pki.rsaSignerKeyPem,
            chainPems: [pki.rootCertPem],
        });
        const tsa = createMockTsaClient(pki);
        const revocationProvider = createMockRevocationProvider(pki);
        const signedPdf = await signPdf(createClassicPdf(), {
            signer,
            level,
            ...(level !== 'B-B' ? { tsa } : {}),
            ...(level === 'B-LT' || level === 'B-LTA' ? { revocationProvider } : {}),
        });

        const pdfPath = join(pki.dir, `interop-${level}.pdf`);
        writeFileSync(pdfPath, signedPdf);
        const result = spawnSync('pdfsig', ['-nocert', '-no-ocsp', pdfPath], { encoding: 'utf8' });
        if (result.error) {
            throw result.error;
        }

        const output = result.stdout;
        expect(output.match(/Signature #\d+:/g)).toHaveLength(signatureCount);
        expect(output).toContain('Signature Validation: Signature is Valid.');
        if (level === 'B-LTA') {
            // Some Poppler builds leave RFC 3161 DocTimeStamps unverified and return status 1; OpenSSL verifies the token below.
            expect([0, 1]).toContain(result.status);
            expect(output).toContain('DocTimeStamp1');

            const signatures = extractExistingSignatures(parsePdfDocument(signedPdf));
            const docTimestamp = signatures.find((signature) => signature.subFilter === 'ETSI.RFC3161');
            if (!docTimestamp) {
                throw new Error('B-LTA PDF is missing its ETSI.RFC3161 DocTimeStamp signature');
            }

            const tokenPath = join(pki.dir, 'interop-B-LTA-timestamp.der');
            const contentPath = join(pki.dir, 'interop-B-LTA-timestamp-content.bin');
            writeFileSync(tokenPath, docTimestamp.contentsDer);
            writeFileSync(contentPath, extractSignedBytes(signedPdf, docTimestamp.byteRange));
            execFileSync('openssl', [
                'ts',
                '-verify',
                '-token_in',
                '-in',
                tokenPath,
                '-data',
                contentPath,
                '-CAfile',
                join(pki.dir, 'root.crt'),
            ]);
        } else {
            expect(result.status, `${result.stderr}\n${result.stdout}`).toBe(0);
            expect(output.match(/Signature Validation:\s*Signature is Valid\./g)).toHaveLength(signatureCount);
        }
    });
});
