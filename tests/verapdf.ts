import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { addDocTimestamp, addLtv, createPemSigner, extendLta, signPdf, verifyPdf } from '../src/index.js';
import { createTinyRgbaPng } from './helpers/png.js';
import {
    assembleClassicPdf, createMockRevocationProvider, createMockTsaClient, createTestPki, type TestPki,
} from './helpers/pki.js';

const target = 'tests/verapdf/target';
const profiles = ['2b', '1b', '1a', '2a', '2u', '3a', '3b', '3u', '4', '4e', '4f'] as const;
type Profile = typeof profiles[number];

function fixture(profile: Profile): Buffer {
    const part = profile[0]!;
    const version = part === '1' ? '1.4' : part === '4' ? '2.0' : '1.7';
    const level = profile.slice(1).toUpperCase();
    const identification = `pdfaid:part="${part}"` +
        (level ? ` pdfaid:conformance="${level}"` : '') + (part === '4' ? ' pdfaid:rev="2020"' : '');
    const xmp = `<?xpacket begin="\uFEFF" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
<rdf:Description rdf:about="" xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/" ${identification}/>
</rdf:RDF></x:xmpmeta>
<?xpacket end="w"?>`;
    const tags = level === 'A' ? '/MarkInfo << /Marked true >> /Lang (en) /StructTreeRoot 5 0 R' : '';
    const names = level === 'F' ? '/Names << /EmbeddedFiles << /Names [(note.txt) 5 0 R] >> >> /AF [5 0 R]' : '';
    const objects = [
        `<< /Type /Catalog /Pages 2 0 R /Metadata 4 0 R ${tags} ${names} >>`,
        '<< /Type /Pages /Count 1 /Kids [3 0 R] >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << >> >>',
        `<< /Type /Metadata /Subtype /XML /Length ${Buffer.byteLength(xmp)} >>\nstream\n${Buffer.from(xmp).toString('latin1')}\nendstream`,
    ];
    if (tags) objects.push('<< /Type /StructTreeRoot /K [6 0 R] >>', '<< /Type /StructElem /S /Document /P 5 0 R >>');
    if (names) objects.push(
        '<< /Type /Filespec /F (note.txt) /UF (note.txt) /AFRelationship /Data /EF << /F 6 0 R /UF 6 0 R >> >>',
        '<< /Type /EmbeddedFile /Subtype /text#2Fplain /Length 4 >>\nstream\nnote\nendstream',
    );
    const id = '00112233445566778899AABBCCDDEEFF';
    return assembleClassicPdf(`%PDF-${version}\n%\xe2\xe3\xcf\xd3\n`,
        objects.map((obj, i) => `${i + 1} 0 obj\n${obj}\nendobj\n`), `/ID [<${id}><${id}>] `);
}

function validate(profile: Profile, dir: string, samples: Record<string, Buffer>) {
    const files = Object.entries(samples).map(([name, pdf]) => {
        const path = join(dir, `${profile}-${name}.pdf`);
        writeFileSync(path, pdf);
        return path;
    });
    const { stdout, status, error, stderr } = spawnSync('java', [
        '-Djava.awt.headless=true', '-XX:TieredStopAtLevel=1', '-XX:ActiveProcessorCount=2',
        '--add-exports=java.base/sun.security.pkcs=ALL-UNNAMED',
        '-jar', `${target}/cli/bin/cli-1.30.4.jar`, '--format', 'json', '--flavour', profile, ...files,
    ], { timeout: 60000, encoding: 'utf8' });
    if (error) throw error;
    const negative = samples.invalid ? 1 : 0;
    if (!stdout.trim()) throw new Error(`veraPDF returned no report (exit ${status}): ${stderr}`);
    const { report } = JSON.parse(stdout);
    expect(report.jobs).toHaveLength(files.length);
    for (const [i, path] of files.entries()) {
        const job = report.jobs[i];
        expect(job.itemDetails.name).toBe(path);
        expect(job.validationResult).toHaveLength(1);
        const result = job.validationResult[0];
        const invalid = path.endsWith('-invalid.pdf');
        expect(result, path).toMatchObject({
            jobEndStatus: 'normal',
            profileName: `PDF/A-${profile} validation profile`,
            compliant: !invalid,
            details: {
                failedRules: invalid ? 1 : 0, failedChecks: invalid ? 1 : 0,
                ruleSummaries: invalid ? [{
                    specification: 'ISO 19005-2:2011', clause: '6.6.2.1', testNumber: 1, ruleStatus: 'FAILED',
                }] : [],
            },
        });
        expect(result.details.passedChecks).toBeGreaterThan(0);
        expect(result.details.passedRules).toBeGreaterThan(0);
    }
    expect(report.batchSummary).toMatchObject({
        totalJobs: files.length, outOfMemory: 0, veraExceptions: 0, failedEncryptedJobs: 0, failedParsingJobs: 0,
        validationSummary: {
            failedJobCount: 0, successfulJobCount: files.length,
            compliantPdfaCount: files.length - negative, nonCompliantPdfaCount: negative,
        },
    });
    expect(status, stderr).toBe(negative);
}

describe('veraPDF preservation', () => {
    let pki: TestPki;
    let fontData: Buffer;
    beforeAll(() => {
        const jar = readFileSync(`${target}/cli/bin/cli-1.30.4.jar`);
        expect(createHash('sha256').update(jar).digest('hex')).toBe('61f833f6766ca277784fe70b2048161b2ca65ee0de2f3ba092b822ba883c63ac');
        fontData = readFileSync(`${target}/NotoSans-Regular.ttf`);
        expect(createHash('sha256').update(fontData).digest('hex')).toBe('b85c38ecea8a7cfb39c24e395a4007474fa5a4fc864f6ee33309eb4948d232d5');
        pki = createTestPki();
    });
    afterAll(() => pki?.cleanup());

    it('rejects missing catalog metadata under ISO 19005-2 6.6.2.1', () => {
        const invalid = Buffer.from(fixture('2b').toString('latin1').replace('/Metadata', '/Metadatu'), 'latin1');
        validate('2b', pki.dir, { invalid });
    });

    it.each(profiles)('preserves PDF/A-%s', async profile => {
        const options = {
            signer: createPemSigner({
                certificate: pki.rsaSignerCertPem, privateKey: pki.rsaSignerKeyPem, certificateChain: [pki.rootCertPem],
            }),
            tsa: createMockTsaClient(pki),
            revocationProvider: createMockRevocationProvider(pki),
        };
        const original = fixture(profile);
        validate(profile, pki.dir, { original });
        const samples: Record<string, Buffer> = {};
        samples.invisible = await signPdf(original, { ...options, level: 'B-B' });
        samples.image = await signPdf(original, {
            ...options, level: 'B-B',
            visible: { rect: [50, 50, 200, 60], image: { data: createTinyRgbaPng(), format: 'png' }, textLines: [] },
        });
        samples.text = await signPdf(original, {
            ...options, level: 'B-B',
            visible: {
                rect: [50, 50, 200, 60], fontData,
                textLines: ['Firma \u03a9'],
            },
        });
        expect(samples.image.includes('/Subtype /Image')).toBe(true);
        expect(samples.image.includes('/SMask')).toBe(false);
        for (const marker of ['/FontFile2', '/CIDFontType2', '/ToUnicode']) {
            expect(samples.text.includes(marker)).toBe(true);
        }
        samples.t = await signPdf(original, { ...options, level: 'B-T' });
        if (!profile.startsWith('1')) {
            samples.lt = await addLtv(samples.t, options);
            samples.lta = await addDocTimestamp(samples.lt, options);
            samples.renewed = await extendLta(samples.lta, options);
        }
        const levels: Record<string, string> = { t: 'B-T', lt: 'B-LT', lta: 'B-LTA', renewed: 'B-LTA' };
        for (const [name, pdf] of Object.entries(samples)) {
            expect(pdf.subarray(0, original.length).equals(original)).toBe(true);
            const result = verifyPdf(pdf, { trustedCertificates: [pki.rootCertPem] });
            expect(result, name).toMatchObject({ valid: true, status: 'TOTAL_PASSED', overallLevel: levels[name] ?? 'B-B' });
            expect(result.signatures).toHaveLength(name === 'renewed' ? 3 : name === 'lta' ? 2 : 1);
        }
        validate(profile, pki.dir, samples);
    });
});
