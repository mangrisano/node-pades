import { execFileSync } from 'node:child_process';
import { createSign, randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PDFDocument, StandardFonts, rgb } from 'pdf-lib';
import { parseCertificate, signPdf, verifyPdf } from '../dist/index.js';

const PORT = Number(process.env.PORT || 3456);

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

const embeddedTtfFont = loadSystemTtf();

// --- Local demo PKI & OpenSSL RFC 3161 TSA ---
const pkiDir = mkdtempSync(join(tmpdir(), 'node-pades-ui-'));
const p = (name) => join(pkiDir, name);
const run = (args) => execFileSync('openssl', args, { cwd: pkiDir, stdio: 'pipe' });

writeFileSync(p('index.txt'), '');
writeFileSync(p('serial'), '1000\n');
writeFileSync(p('crlnumber'), '01\n');
writeFileSync(p('tsaserial'), '01\n');
writeFileSync(
    p('ca.cnf'),
    `[ca]
default_ca = CA_default

[CA_default]
dir = ${pkiDir}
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

[tsa]
default_tsa = tsa_config1

[tsa_config1]
dir = ${pkiDir}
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

run(['genrsa', '-out', p('root.key'), '2048']);
run([
    'req', '-x509', '-new', '-key', p('root.key'), '-sha256', '-days', '3650',
    '-subj', '/CN=node-pades Visual Demo Root CA', '-config', p('ca.cnf'), '-extensions', 'v3_ca',
    '-out', p('root.crt'),
]);
run(['genrsa', '-out', p('signer.key'), '2048']);
run(['req', '-new', '-key', p('signer.key'), '-subj', '/CN=Demo Signer', '-out', p('signer.csr')]);
run([
    'x509', '-req', '-in', p('signer.csr'), '-CA', p('root.crt'), '-CAkey', p('root.key'),
    '-CAcreateserial', '-days', '365', '-sha256', '-extfile', p('ca.cnf'), '-extensions', 'v3_signer',
    '-out', p('signer.crt'),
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

const rootCertPem = readFileSync(p('root.crt'), 'utf8');
const rootCertDer = parseCertificate(rootCertPem).rawDer;
const signerCertPem = readFileSync(p('signer.crt'), 'utf8');
const signerKeyPem = readFileSync(p('signer.key'), 'utf8');
const crlDer = readFileSync(p('root.crl.der'));

const demoSigner = {
    async getCertificate() {
        return signerCertPem;
    },
    async getCertificateChain() {
        return [rootCertPem];
    },
    async sign({ signedAttrsDer, hashAlgorithm }) {
        const s = createSign(hashAlgorithm);
        s.update(signedAttrsDer);
        s.end();
        return s.sign(signerKeyPem);
    },
};

const demoTsa = {
    async getTimestampToken(digest, hashAlgorithm) {
        const id = randomBytes(4).toString('hex');
        const reqPath = p(`req-${id}.tsq`);
        const respPath = p(`resp-${id}.tsr`);
        const tokPath = p(`tok-${id}.der`);
        execFileSync('openssl', [
            'ts', '-query', `-${hashAlgorithm}`, '-digest', digest.toString('hex'),
            '-cert', '-no_nonce', '-out', reqPath,
        ], { stdio: 'pipe' });
        execFileSync('openssl', [
            'ts', '-reply', '-config', p('ca.cnf'), '-queryfile', reqPath, '-out', respPath,
        ], { stdio: 'pipe' });
        execFileSync('openssl', [
            'ts', '-reply', '-in', respPath, '-token_out', '-out', tokPath,
        ], { stdio: 'pipe' });
        return readFileSync(tokPath);
    },
};

const demoRevocation = {
    async collectValidationData(certs) {
        return { certs: [...certs, rootCertDer], ocsps: [], crls: [crlDer] };
    },
};

async function createSamplePdf() {
    const doc = await PDFDocument.create();
    const font = await doc.embedFont(StandardFonts.Helvetica);
    const bold = await doc.embedFont(StandardFonts.HelveticaBold);

    const p1 = doc.addPage([595, 842]);
    p1.drawText('SAMPLE CONTRACT DOCUMENT', { x: 60, y: 760, size: 20, font: bold, color: rgb(0.1, 0.2, 0.4) });
    p1.drawText('Drag and resize the signature box anywhere on this page, then click "Sign PDF".', {
        x: 60, y: 730, size: 11, font, color: rgb(0.35, 0.35, 0.35),
    });
    for (let i = 0; i < 12; i++) {
        p1.drawText(
            `Clause ${i + 1}. This is sample agreement text demonstrating interactive PAdES visible signature placement.`,
            { x: 60, y: 670 - i * 32, size: 10, font, color: rgb(0.2, 0.2, 0.2) },
        );
    }

    const p2 = doc.addPage([595, 842]);
    p2.drawText('PAGE 2 - APPENDIX', { x: 60, y: 760, size: 18, font: bold, color: rgb(0.1, 0.2, 0.4) });
    p2.drawText('You can also place a signature on page 2.', { x: 60, y: 725, size: 11, font });

    return Buffer.from(await doc.save({ useObjectStreams: true }));
}

const samplePdfBuf = await createSamplePdf();

const HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>node-pades Visual Signature Placer</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.min.js"></script>
<style>
    * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
    body { margin: 0; display: flex; height: 100vh; background: #1e222a; color: #e6e9ef; }
    aside { width: 320px; padding: 18px; background: #262b36; overflow-y: auto; border-right: 1px solid #363d4d; display: flex; flex-direction: column; gap: 12px; }
    h2 { margin: 0 0 4px; font-size: 16px; }
    label { display: block; font-size: 12px; color: #a7b0c2; margin-bottom: 4px; }
    input, select, textarea, button { width: 100%; padding: 7px 9px; border-radius: 6px; border: 1px solid #3c4456; background: #1c2028; color: #e6e9ef; font-size: 13px; }
    button { background: #2563eb; border: none; font-weight: 600; cursor: pointer; padding: 10px; }
    button:hover { background: #1d4ed8; }
    button.secondary { background: #374151; }
    button.secondary:hover { background: #4b5563; }
    .row { display: flex; gap: 8px; }
    .coords { font-family: monospace; font-size: 11px; background: #151820; padding: 8px; border-radius: 6px; color: #93c5fd; }
    main { flex: 1; display: flex; flex-direction: column; align-items: center; overflow: auto; padding: 20px; gap: 12px; }
    .toolbar { display: flex; gap: 10px; align-items: center; }
    .toolbar button { width: auto; padding: 6px 12px; }
    #stage { position: relative; display: inline-block; box-shadow: 0 12px 40px rgba(0,0,0,0.45); background: #fff; user-select: none; }
    #pdfCanvas { display: block; }
    #sigBox {
        position: absolute; border: 2px dashed #2563eb; background: rgba(37, 99, 235, 0.14);
        cursor: move; display: flex; align-items: center; justify-content: center;
        color: #1e3a8a; font-size: 11px; font-weight: 600; text-align: center; padding: 4px; overflow: hidden;
    }
    #sigBox img { max-width: 100%; max-height: 100%; pointer-events: none; }
    #resizeHandle {
        position: absolute; right: -5px; bottom: -5px; width: 12px; height: 12px;
        background: #2563eb; border: 2px solid #fff; border-radius: 2px; cursor: nwse-resize;
    }
    #status { font-size: 12px; white-space: pre-wrap; background: #151820; padding: 8px; border-radius: 6px; display: none; }
    #drawPad { background: #fff; border-radius: 6px; cursor: crosshair; width: 100%; height: 80px; }
</style>
</head>
<body>
<aside>
    <h2>node-pades Visual Signer</h2>
    <div>
        <label>PDF Document (optional upload)</label>
        <input type="file" id="pdfInput" accept="application/pdf" />
    </div>
    <div class="row">
        <div style="flex:1">
            <label>PAdES Level</label>
            <select id="level">
                <option value="B-B">B-B</option>
                <option value="B-T">B-T</option>
                <option value="B-LT">B-LT</option>
                <option value="B-LTA" selected>B-LTA</option>
            </select>
        </div>
        <div style="flex:1">
            <label>Image Fit</label>
            <select id="imageFit">
                <option value="left">Logo left</option>
                <option value="fill">Fill box</option>
                <option value="background">Background</option>
            </select>
        </div>
    </div>
    <div>
        <label>Signer Name</label>
        <input id="signerName" value="John Doe" />
    </div>
    <div>
        <label>Reason</label>
        <input id="reason" value="Document Approval" />
    </div>
    <div>
        <label>Custom Stamp / Signature Image (PNG/JPEG)</label>
        <input type="file" id="imgInput" accept="image/png,image/jpeg" />
    </div>
    <div>
        <label>Or draw handwritten signature (transparent PNG)</label>
        <canvas id="drawPad" width="280" height="80"></canvas>
        <div class="row" style="margin-top:4px">
            <button type="button" class="secondary" id="clearDraw" style="padding:5px">Clear</button>
            <button type="button" class="secondary" id="useDraw" style="padding:5px">Use Drawing</button>
        </div>
    </div>
    <div class="row" style="align-items:center">
        <input type="checkbox" id="imageOnly" style="width:auto" />
        <label for="imageOnly" style="margin:0">Image only (hide text & border)</label>
    </div>
    <div class="row" style="align-items:center">
        <input type="checkbox" id="pdfAMode" style="width:auto" checked />
        <label for="pdfAMode" style="margin:0">PDF/A-safe mode (embedded TTF + flatten alpha)</label>
    </div>
    <div class="coords" id="coordsBox"></div>
    <button id="signBtn">Sign & Download PDF</button>
    <div id="status"></div>
</aside>
<main>
    <div class="toolbar">
        <button class="secondary" id="prevPage">Prev</button>
        <span id="pageLabel">Page 1 / 1</span>
        <button class="secondary" id="nextPage">Next</button>
    </div>
    <div id="stage">
        <canvas id="pdfCanvas"></canvas>
        <div id="sigBox">
            <span id="sigPreview">Signature Box</span>
            <div id="resizeHandle"></div>
        </div>
    </div>
</main>
<script>
pdfjsLib.GlobalWorkerOptions.workerSrc = 'https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js';

let currentPdfBytes = null;
let pdfDoc = null;
let pageNum = 1;
let customImageDataUrl = null;
let customImageFormat = 'png';

// Normalized rect [x, y, w, h] in 0..1 (top-left origin)
let rect = { x: 0.1, y: 0.78, w: 0.42, h: 0.1 };

const canvas = document.getElementById('pdfCanvas');
const ctx = canvas.getContext('2d');
const sigBox = document.getElementById('sigBox');
const sigPreview = document.getElementById('sigPreview');
const coordsBox = document.getElementById('coordsBox');
const statusEl = document.getElementById('status');

function updateBoxUi() {
    const cw = canvas.width;
    const ch = canvas.height;
    sigBox.style.left = (rect.x * cw) + 'px';
    sigBox.style.top = (rect.y * ch) + 'px';
    sigBox.style.width = (rect.w * cw) + 'px';
    sigBox.style.height = (rect.h * ch) + 'px';
    coordsBox.textContent =
        'pageIndex: ' + (pageNum - 1) + '\\n' +
        'origin: "top-left", units: "percent"\\n' +
        'rect: [' + [rect.x, rect.y, rect.w, rect.h].map(n => n.toFixed(3)).join(', ') + ']';
}

async function renderPage(num) {
    const page = await pdfDoc.getPage(num);
    const viewport = page.getViewport({ scale: 1.15 });
    canvas.width = viewport.width;
    canvas.height = viewport.height;
    await page.render({ canvasContext: ctx, viewport }).promise;
    document.getElementById('pageLabel').textContent = 'Page ' + num + ' / ' + pdfDoc.numPages;
    updateBoxUi();
}

async function loadPdfBytes(bytes) {
    currentPdfBytes = bytes;
    pdfDoc = await pdfjsLib.getDocument({ data: bytes.slice() }).promise;
    pageNum = 1;
    await renderPage(pageNum);
}

// Load default sample PDF
fetch('/sample.pdf').then(r => r.arrayBuffer()).then(buf => loadPdfBytes(new Uint8Array(buf)));

document.getElementById('pdfInput').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    await loadPdfBytes(new Uint8Array(await file.arrayBuffer()));
});

document.getElementById('prevPage').onclick = () => { if (pdfDoc && pageNum > 1) renderPage(--pageNum); };
document.getElementById('nextPage').onclick = () => { if (pdfDoc && pageNum < pdfDoc.numPages) renderPage(++pageNum); };

// Drag & Resize sigBox
let mode = null, startX = 0, startY = 0, startRect = null;
sigBox.addEventListener('mousedown', (e) => {
    mode = e.target.id === 'resizeHandle' ? 'resize' : 'drag';
    startX = e.clientX; startY = e.clientY; startRect = { ...rect };
    e.preventDefault();
});
window.addEventListener('mousemove', (e) => {
    if (!mode) return;
    const dx = (e.clientX - startX) / canvas.width;
    const dy = (e.clientY - startY) / canvas.height;
    if (mode === 'drag') {
        rect.x = Math.max(0, Math.min(1 - rect.w, startRect.x + dx));
        rect.y = Math.max(0, Math.min(1 - rect.h, startRect.y + dy));
    } else {
        rect.w = Math.max(0.08, Math.min(1 - rect.x, startRect.w + dx));
        rect.h = Math.max(0.04, Math.min(1 - rect.y, startRect.h + dy));
    }
    updateBoxUi();
});
window.addEventListener('mouseup', () => { mode = null; });

// Image upload
document.getElementById('imgInput').addEventListener('change', (e) => {
    const file = e.target.files[0];
    if (!file) return;
    customImageFormat = file.type === 'image/jpeg' ? 'jpeg' : 'png';
    const reader = new FileReader();
    reader.onload = () => {
        customImageDataUrl = reader.result;
        sigPreview.innerHTML = '<img src="' + customImageDataUrl + '" />';
    };
    reader.readAsDataURL(file);
});

// Simple drawing pad
const pad = document.getElementById('drawPad');
const pctx = pad.getContext('2d');
pctx.lineWidth = 2.5; pctx.lineCap = 'round'; pctx.strokeStyle = '#1e3a8a';
let drawing = false;
pad.onmousedown = (e) => { drawing = true; pctx.beginPath(); pctx.moveTo(e.offsetX, e.offsetY); };
pad.onmousemove = (e) => { if (!drawing) return; pctx.lineTo(e.offsetX, e.offsetY); pctx.stroke(); };
window.addEventListener('mouseup', () => { drawing = false; });
document.getElementById('clearDraw').onclick = () => { pctx.clearRect(0, 0, pad.width, pad.height); };
document.getElementById('useDraw').onclick = () => {
    customImageFormat = 'png';
    customImageDataUrl = pad.toDataURL('image/png');
    sigPreview.innerHTML = '<img src="' + customImageDataUrl + '" />';
    document.getElementById('imageOnly').checked = true;
    document.getElementById('imageFit').value = 'fill';
};

// Sign & download
document.getElementById('signBtn').onclick = async () => {
    statusEl.style.display = 'block';
    statusEl.textContent = 'Signing PDF...';
    const imageOnly = document.getElementById('imageOnly').checked;
    const signerName = document.getElementById('signerName').value;
    const reason = document.getElementById('reason').value;
    let bin = '';
    for (let i = 0; i < currentPdfBytes.length; i++) bin += String.fromCharCode(currentPdfBytes[i]);
    const payload = {
        pdfBase64: btoa(bin),
        level: document.getElementById('level').value,
        pdfA: document.getElementById('pdfAMode').checked,
        name: signerName,
        reason,
        visible: {
            pageIndex: pageNum - 1,
            origin: 'top-left',
            units: 'percent',
            rect: [rect.x, rect.y, rect.w, rect.h],
            imageFit: document.getElementById('imageFit').value,
            border: !imageOnly,
            textLines: imageOnly ? [] : ['Digitally signed by ' + signerName, 'Reason: ' + reason, new Date().toISOString().slice(0, 19) + 'Z'],
        },
        imageBase64: customImageDataUrl ? customImageDataUrl.split(',')[1] : null,
        imageFormat: customImageFormat,
    };

    const res = await fetch('/sign', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) {
        statusEl.textContent = 'Error: ' + data.error;
        return;
    }

    const signedBytes = Uint8Array.from(atob(data.pdfBase64), c => c.charCodeAt(0));
    // Preview the signed PDF immediately & trigger download
    await loadPdfBytes(signedBytes);
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([signedBytes], { type: 'application/pdf' }));
    a.download = 'signed-' + payload.level.toLowerCase() + '.pdf';
    a.click();

    statusEl.textContent =
        'Signed successfully!\\n' +
        'Valid: ' + data.verification.valid + ' | Level: ' + data.verification.overallLevel + ' | PDF/A-safe: ' + payload.pdfA + '\\n' +
        'Signatures: ' + data.verification.signatures.length;
};
</script>
</body>
</html>`;

const server = createServer(async (req, res) => {
    try {
        if (req.method === 'GET' && req.url === '/') {
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            res.end(HTML);
            return;
        }
        if (req.method === 'GET' && req.url === '/sample.pdf') {
            res.writeHead(200, { 'Content-Type': 'application/pdf' });
            res.end(samplePdfBuf);
            return;
        }
        if (req.method === 'POST' && req.url === '/sign') {
            const chunks = [];
            for await (const c of req) chunks.push(c);
            const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            const pdfBuf = Buffer.from(body.pdfBase64, 'base64');

            const visible = { ...body.visible };
            if (body.pdfA && visible.textLines && visible.textLines.length > 0 && embeddedTtfFont) {
                visible.fontData = embeddedTtfFont;
            }
            if (body.imageBase64) {
                visible.image = {
                    data: Buffer.from(body.imageBase64, 'base64'),
                    format: body.imageFormat === 'jpeg' ? 'jpeg' : 'png',
                };
            }

            const signed = await signPdf(pdfBuf, {
                signer: demoSigner,
                level: body.level,
                pdfA: Boolean(body.pdfA),
                tsa: demoTsa,
                revocationProvider: demoRevocation,
                name: body.name,
                reason: body.reason,
                visible,
            });

            const verification = verifyPdf(signed, { trustedCertificates: [rootCertPem] });
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ pdfBase64: signed.toString('base64'), verification }));
            return;
        }
        res.writeHead(404);
        res.end('Not found');
    } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
    }
});

server.listen(PORT, '127.0.0.1', () => {
    console.log(`Visual PAdES Signer running at http://127.0.0.1:${PORT}`);
});

process.on('SIGINT', () => {
    rmSync(pkiDir, { recursive: true, force: true });
    process.exit(0);
});
