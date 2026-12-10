import { execFileSync } from 'node:child_process';
import { createSign, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { deflateSync } from 'node:zlib';
import { PDFDocument, StandardFonts, rgb } from 'pdf-lib';
import { parseCertificate, signPdf, verifyPdf } from '../dist/index.js';

const OUTPUT_DIR = resolve('demo-output');
mkdirSync(OUTPUT_DIR, { recursive: true });

function loadSystemTtf() {
    const candidates = [
        '/System/Library/Fonts/Supplemental/Arial.ttf',
        '/System/Library/Fonts/Supplemental/Verdana.ttf',
        '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf',
        '/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf',
    ];
    for (const path of candidates) {
        if (existsSync(path)) return readFileSync(path);
    }
    return undefined;
}

function createDemoPki() {
    const dir = mkdtempSync(join(tmpdir(), 'node-pades-demo-'));
    const p = (name) => join(dir, name);
    const run = (args) => execFileSync('openssl', args, { cwd: dir, stdio: 'pipe' });

    writeFileSync(p('index.txt'), '');
    writeFileSync(p('serial'), '1000\n');
    writeFileSync(p('crlnumber'), '01\n');
    writeFileSync(
        p('ca.cnf'),
        `[ca]
default_ca = CA_default

[CA_default]
dir = ${dir}
database = $dir/index.txt
new_certs_dir = $dir
certificate = $dir/root.crt
private_key = $dir/root.key
serial = $dir/serial
crlnumber = $dir/crlnumber
default_md = sha256
default_days = 365
default_crl_days = 30
policy = policy_any

[policy_any]
commonName = supplied

[v3_ca]
subjectKeyIdentifier = hash
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign

[v3_signer]
subjectKeyIdentifier = hash
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, nonRepudiation

[v3_tsa]
subjectKeyIdentifier = hash
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, timeStamping
`,
    );

    run(['genrsa', '-out', p('root.key'), '2048']);
    run([
        'req', '-x509', '-new', '-key', p('root.key'), '-sha256', '-days', '3650',
        '-subj', '/CN=node-pades Demo Root CA', '-config', p('ca.cnf'), '-extensions', 'v3_ca',
        '-out', p('root.crt'),
    ]);

    run(['genrsa', '-out', p('signer1.key'), '2048']);
    run(['req', '-new', '-key', p('signer1.key'), '-subj', '/CN=John Doe (RSA)', '-out', p('signer1.csr')]);
    run([
        'x509', '-req', '-in', p('signer1.csr'), '-CA', p('root.crt'), '-CAkey', p('root.key'),
        '-CAcreateserial', '-days', '365', '-sha256', '-extfile', p('ca.cnf'), '-extensions', 'v3_signer',
        '-out', p('signer1.crt'),
    ]);

    run(['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', p('signer2.key')]);
    run(['req', '-new', '-key', p('signer2.key'), '-subj', '/CN=Jane Smith (ECDSA)', '-out', p('signer2.csr')]);
    run([
        'x509', '-req', '-in', p('signer2.csr'), '-CA', p('root.crt'), '-CAkey', p('root.key'),
        '-CAcreateserial', '-days', '365', '-sha256', '-extfile', p('ca.cnf'), '-extensions', 'v3_signer',
        '-out', p('signer2.crt'),
    ]);

    run(['genrsa', '-out', p('tsa.key'), '2048']);
    run(['req', '-new', '-key', p('tsa.key'), '-subj', '/CN=node-pades Demo TSA', '-out', p('tsa.csr')]);
    run([
        'x509', '-req', '-in', p('tsa.csr'), '-CA', p('root.crt'), '-CAkey', p('root.key'),
        '-CAcreateserial', '-days', '365', '-sha256', '-extfile', p('ca.cnf'), '-extensions', 'v3_tsa',
        '-out', p('tsa.crt'),
    ]);

    run(['ca', '-config', p('ca.cnf'), '-gencrl', '-out', p('root.crl.pem')]);
    run(['crl', '-in', p('root.crl.pem'), '-outform', 'DER', '-out', p('root.crl.der')]);

    return {
        rootCertPem: readFileSync(p('root.crt'), 'utf8'),
        signer1CertPem: readFileSync(p('signer1.crt'), 'utf8'),
        signer1KeyPem: readFileSync(p('signer1.key'), 'utf8'),
        signer2CertPem: readFileSync(p('signer2.crt'), 'utf8'),
        signer2KeyPem: readFileSync(p('signer2.key'), 'utf8'),
        tsaCertPem: readFileSync(p('tsa.crt'), 'utf8'),
        tsaKeyPem: readFileSync(p('tsa.key'), 'utf8'),
        crlDer: readFileSync(p('root.crl.der')),
        cleanup: () => rmSync(dir, { recursive: true, force: true }),
    };
}

function makeAsyncSigner(certPem, keyPem, chainPems) {
    return {
        async getCertificate() {
            return certPem;
        },
        async getCertificateChain() {
            return chainPems;
        },
        async sign({ signedAttrsDer, hashAlgorithm }) {
            const s = createSign(hashAlgorithm);
            s.update(signedAttrsDer);
            s.end();
            return s.sign(keyPem);
        },
    };
}

function createSealPng(size = 64) {
    const crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
        let c = n;
        for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
        crcTable[n] = c >>> 0;
    }
    const crc32 = (buf) => {
        let c = 0xffffffff;
        for (let i = 0; i < buf.length; i++) c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
        return (c ^ 0xffffffff) >>> 0;
    };
    const chunk = (type, data) => {
        const t = Buffer.from(type, 'ascii');
        const l = Buffer.alloc(4);
        l.writeUInt32BE(data.length, 0);
        const cr = Buffer.alloc(4);
        cr.writeUInt32BE(crc32(Buffer.concat([t, data])), 0);
        return Buffer.concat([l, t, data, cr]);
    };

    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(size, 0);
    ihdr.writeUInt32BE(size, 4);
    ihdr[8] = 8;
    ihdr[9] = 6; // RGBA

    const stride = 1 + size * 4;
    const raw = Buffer.alloc(size * stride);
    const cx = (size - 1) / 2;
    const cy = (size - 1) / 2;
    const rOuter = size * 0.46;
    const rInner = size * 0.39;

    for (let y = 0; y < size; y++) {
        raw[y * stride] = 0;
        for (let x = 0; x < size; x++) {
            const off = y * stride + 1 + x * 4;
            const dist = Math.hypot(x - cx, y - cy);

            if (dist <= rOuter) {
                const isRing = dist > rInner;
                const nx = x / size;
                const ny = y / size;
                const onLeg1 = nx >= 0.28 && nx <= 0.46 && Math.abs(ny - (0.50 + (nx - 0.28) * 0.95)) < 0.055;
                const onLeg2 = nx >= 0.44 && nx <= 0.72 && Math.abs(ny - (0.67 - (nx - 0.44) * 1.15)) < 0.055;

                if (onLeg1 || onLeg2) {
                    raw[off] = 255;
                    raw[off + 1] = 255;
                    raw[off + 2] = 255;
                    raw[off + 3] = 255;
                } else if (isRing) {
                    raw[off] = 20;
                    raw[off + 1] = 82;
                    raw[off + 2] = 168;
                    raw[off + 3] = 255;
                } else {
                    raw[off] = 37;
                    raw[off + 1] = 117;
                    raw[off + 2] = 219;
                    raw[off + 3] = 255;
                }
            } else {
                raw[off + 3] = 0;
            }
        }
    }

    return Buffer.concat([
        Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
        chunk('IHDR', ihdr),
        chunk('IDAT', deflateSync(raw)),
        chunk('IEND', Buffer.alloc(0)),
    ]);
}

async function createSamplePdf() {
    const doc = await PDFDocument.create();
    const font = await doc.embedFont(StandardFonts.Helvetica);
    const bold = await doc.embedFont(StandardFonts.HelveticaBold);

    const p1 = doc.addPage([595, 842]);
    p1.drawText('DIGITAL SIGNATURE DEMO DOCUMENT', { x: 60, y: 760, size: 20, font: bold, color: rgb(0.1, 0.2, 0.4) });
    p1.drawText('Generated by node-pades (ETSI EN 319 142-1 PAdES B-B / B-T / B-LT / B-LTA)', {
        x: 60, y: 735, size: 11, font, color: rgb(0.35, 0.35, 0.35),
    });
    p1.drawText(
        'This sample PDF demonstrates incremental multi-signing with visible signature appearances,\n' +
        'an embedded PNG seal with alpha transparency, /DSS Long-Term Validation data, and an\n' +
        'RFC 3161 Document Time-Stamp (PAdES B-LTA).',
        { x: 60, y: 680, size: 11, font, lineHeight: 16, color: rgb(0.15, 0.15, 0.15) },
    );
    p1.drawText('First Signature (Page 1 - RSA-2048, DocMDP P=2):', { x: 60, y: 200, size: 11, font: bold });

    const p2 = doc.addPage([595, 842]);
    p2.drawText('PAGE 2 - COUNTERSIGNATURE & ARCHIVAL SEAL', { x: 60, y: 760, size: 16, font: bold, color: rgb(0.1, 0.2, 0.4) });
    p2.drawText('Second Signature (Page 2 - ECDSA P-256, PAdES B-LTA):', { x: 60, y: 200, size: 11, font: bold });

    return Buffer.from(await doc.save({ useObjectStreams: true }));
}

function createOpenSslTsa(pki) {
    const tsaDir = mkdtempSync(join(tmpdir(), 'node-pades-tsa-'));
    const p = (n) => join(tsaDir, n);
    writeFileSync(p('tsa.crt'), pki.tsaCertPem);
    writeFileSync(p('tsa.key'), pki.tsaKeyPem);
    writeFileSync(p('root.crt'), pki.rootCertPem);
    writeFileSync(p('tsaserial'), '01\n');
    writeFileSync(
        p('tsa.cnf'),
        `[tsa]
default_tsa = tsa_config1

[tsa_config1]
dir = ${tsaDir}
serial = $dir/tsaserial
signer_cert = $dir/tsa.crt
certs = $dir/root.crt
signer_key = $dir/tsa.key
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256, sha384, sha512
ess_cert_id_alg = sha256
`,
    );

    return {
        async getTimestampToken(digest, hashAlgorithm) {
            const reqPath = p(`req-${randomBytes(4).toString('hex')}.tsq`);
            const respPath = p(`resp-${randomBytes(4).toString('hex')}.tsr`);
            const tokPath = p(`tok-${randomBytes(4).toString('hex')}.der`);
            execFileSync('openssl', [
                'ts', '-query', `-${hashAlgorithm}`, '-digest', digest.toString('hex'),
                '-cert', '-no_nonce', '-out', reqPath,
            ], { stdio: 'pipe' });
            execFileSync('openssl', [
                'ts', '-reply', '-config', p('tsa.cnf'), '-queryfile', reqPath, '-out', respPath,
            ], { stdio: 'pipe' });
            execFileSync('openssl', [
                'ts', '-reply', '-in', respPath, '-token_out', '-out', tokPath,
            ], { stdio: 'pipe' });
            return readFileSync(tokPath);
        },
        cleanup: () => rmSync(tsaDir, { recursive: true, force: true }),
    };
}

const pki = createDemoPki();
const tsa = createOpenSslTsa(pki);
try {
    const basePdf = await createSamplePdf();
    const sealPng = createSealPng(64);
    const fontData = loadSystemTtf();
    const rootCertDer = parseCertificate(pki.rootCertPem).rawDer;

    const signer1 = makeAsyncSigner(pki.signer1CertPem, pki.signer1KeyPem, [pki.rootCertPem]);
    const signer2 = makeAsyncSigner(pki.signer2CertPem, pki.signer2KeyPem, [pki.rootCertPem]);

    // 1st signature: Page 1, RSA, PDF/A-safe (embedded TTF + flattened PNG alpha), top-left % coords, DocMDP=2, PAdES B-T
    const step1 = await signPdf(basePdf, {
        signer: signer1,
        level: 'B-T',
        pdfA: Boolean(fontData),
        tsa,
        docMdpPermission: 2,
        reason: 'Approved by Legal',
        location: 'Milan, IT',
        name: 'John Doe',
        visible: {
            pageIndex: 0,
            origin: 'top-left',
            units: 'percent',
            rect: [0.1, 0.78, 0.47, 0.09],
            fontData,
            image: { data: sealPng, format: 'png' },
            textLines: [
                'Digitally signed by John Doe',
                'Reason: Approved by Legal (PDF/A-safe)',
                'Location: Milan, IT',
                `Date: ${new Date().toISOString().slice(0, 19)}Z`,
            ],
            backgroundColor: [0.95, 0.97, 1.0],
            borderColor: [0.2, 0.4, 0.75],
            border: true,
            fontSize: 9,
        },
    });

    // 2nd signature: Page 2, ECDSA P-256, PDF/A-safe, top-left % coords, PAdES B-LTA (/DSS + DocTimeStamp)
    const finalPdf = await signPdf(step1, {
        signer: signer2,
        level: 'B-LTA',
        pdfA: Boolean(fontData),
        tsa,
        revocationProvider: {
            async collectValidationData(certs) {
                return { certs: [...certs, rootCertDer], ocsps: [], crls: [pki.crlDer] };
            },
        },
        reason: 'Final Countersignature',
        location: 'Rome, IT',
        name: 'Jane Smith',
        visible: {
            pageIndex: 1,
            origin: 'top-left',
            units: 'percent',
            rect: [0.1, 0.78, 0.47, 0.09],
            fontData,
            image: { data: sealPng, format: 'png' },
            textLines: [
                'Digitally signed by Jane Smith',
                'Reason: Final Countersignature',
                'Level: PAdES B-LTA + PDF/A-safe',
                `Date: ${new Date().toISOString().slice(0, 19)}Z`,
            ],
            backgroundColor: [0.94, 0.99, 0.95],
            borderColor: [0.15, 0.55, 0.3],
            border: true,
            fontSize: 9,
        },
    });

    const pdfPath = join(OUTPUT_DIR, 'signed-demo.pdf');
    const caPath = join(OUTPUT_DIR, 'root-ca.crt');
    writeFileSync(pdfPath, finalPdf);
    writeFileSync(caPath, pki.rootCertPem);

    const verification = verifyPdf(finalPdf, { trustedCertificates: [pki.rootCertPem] });
    console.log('Generated:', pdfPath);
    console.log('Root CA:  ', caPath);
    console.log('PDF/A:    ', Boolean(fontData) ? 'enabled (embedded TrueType + flattened alpha)' : 'disabled (no system TTF found)');
    console.log('Valid:    ', verification.valid);
    console.log('Level:    ', verification.overallLevel);
    console.log('DSS:      ', verification.dssCounts);
    for (const s of verification.signatures) {
        console.log(
            ` - ${s.fieldName} (${s.subFilter}) valid=${s.valid} level=${s.detectedLevel ?? 'DocTS'} revocation=${s.revocationStatus ?? 'n/a'}`,
        );
    }
} finally {
    tsa.cleanup();
    pki.cleanup();
}
