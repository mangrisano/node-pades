# node-pades

Zero-dependency Node.js TypeScript library for **PAdES** (**B-B**, **B-T**, **B-LT**, **B-LTA**) PDF digital signatures compliant with **ETSI EN 319 142-1 V1.2.1**, **ISO 32000-1 / ISO 32000-2**, **ISO 19005 (PDF/A-safe)**, **RFC 5652**, **RFC 5035**, **RFC 3161**, **RFC 6960**, and **RFC 5280**.

## Features

- **All PAdES conformance levels**: `B-B`, `B-T` (RFC 3161), `B-LT` (`/DSS` + `/VRI` + OCSP/CRL + AIA `caIssuers`), `B-LTA` (`DocTimeStamp` `/ETSI.RFC3161`)
- **PDF/A-safe signing (`pdfA: true`)**: preserves ISO 19005-1/2/3 compliance with native TrueType (`.ttf`) font embedding (`/FontFile2`), automatic PNG alpha flattening (no `/SMask` for PDF/A-1b), and compliant `/AP /N` appearances on all widgets
- **Custom Async `Signer`**: decoupled interface for HSM, KMS, PKCS#11, and remote signing services (supports RSA PKCS#1 v1.5, RSA-PSS, ECDSA, and both CMS `SignerInfo` v1 `IssuerAndSerialNumber` and v3 `SubjectKeyIdentifier`)
- **True PDF Incremental Updates**: preserves all original PDF bytes untouched (compatible with classic xref tables and PDF 1.5+ xref/object streams)
- **Incremental multi-signing & `/DocMDP` certification**: apply multiple sequential signatures without invalidating previous ones, plus ISO 32000-1 `/DocMDP` permission levels (`1`, `2`, `3`)
- **Frontend-ready visible signatures**: placeable on any page with `origin: 'top-left' | 'bottom-left'`, `units: 'points' | 'percent'`, custom text/colors, embedded `.ttf` fonts, JPEG/PNG images (`imageFit: 'left' | 'fill' | 'background'`), or image-only canvas stamps (`textLines: []`)
- **Strict verification (`verifyPdf`)**: validates `/ByteRange` integrity, CMS cryptographic signature, `ESSCertIDv2`, RFC 3161 timestamps (`nonce`, `messageImprint`, TSA `id-kp-timeStamping` EKU), RFC 5280 chain constraints (`BasicConstraints`, `KeyUsage`, `pathLenConstraint`), cryptographic OCSP/CRL revocation status from `/DSS`, and automatic PAdES level detection
- **Dual ESM + CJS build** with TypeScript declarations (`.d.ts` / `.d.cts`)

## Example: Custom Async Signer (HSM / KMS / Remote Signing)

```ts
import { readFileSync, writeFileSync } from 'node:fs';
import { signPdf, verifyPdf, type Signer } from 'node-pades';

const remoteSigner: Signer = {
    signatureAlgorithm: 'rsa-pkcs1v15', // or 'rsa-pss' | 'ecdsa'
    async getCertificate() {
        return mySignerCertPemOrDer;
    },
    async getCertificateChain() {
        return [intermediateCaCertPem, rootCaCertPem];
    },
    async sign({ signedAttrsDer, digest, hashAlgorithm, signatureAlgorithm }) {
        // Send `signedAttrsDer` or the pre-hashed `digest` to your HSM / KMS / remote signing API
        return await callMyRemoteSigningApi({ digest, hashAlgorithm, signatureAlgorithm });
    },
};

const pdf = readFileSync('document-pdfa.pdf');

// PAdES B-LTA + PDF/A-safe signature using frontend top-left % coordinates
const signedPdf = await signPdf(pdf, {
    signer: remoteSigner,
    level: 'B-LTA',
    pdfA: true,
    docMdpPermission: 2,
    reason: 'Contract approval',
    location: 'New York, US',
    tsa: {
        url: 'https://tsa.example.com/tsp',
        username: 'user',
        password: 'secret',
    },
    visible: {
        pageIndex: 0,
        origin: 'top-left',
        units: 'percent',
        rect: [0.1, 0.8, 0.35, 0.1],
        // Option A: image-only stamp/handwritten signature exported from a frontend canvas
        image: { data: readFileSync('stamp.png'), format: 'png' },
        imageFit: 'fill',
        textLines: [],
        border: false,
        // Option B: PDF/A-safe vector text by providing a TrueType font:
        // fontData: readFileSync('Roboto-Regular.ttf'),
        // textLines: ['Digitally signed by John Doe', 'Contract approval'],
    },
});

writeFileSync('document-signed.pdf', signedPdf);

// Verify
const report = verifyPdf(signedPdf, {
    trustedCertificates: [rootCaCertPem],
});
console.log(report.valid, report.overallLevel, report.signatures);
```

## Upgrading Existing Signatures

```ts
import { addLtv, addDocTimestamp } from 'node-pades';

const withLtv = await addLtv(signedBtPdf, { revocationProvider });
const withLta = await addDocTimestamp(withLtv, { tsa: { url: 'https://tsa.example.com/tsp' } });
```

## Interactive Demos & Development Scripts

```bash
npm run typecheck   # TypeScript type checking
npm test            # Vitest suite (real OpenSSL PKI, CRL/OCSP, PDF/A, openssl cms -verify)
npm run build       # Dual ESM + CJS + DTS build in dist/
npm run demo        # Generate a sample multi-signed PAdES B-LTA PDF in demo-output/
npm run demo:ui     # Launch local interactive visual signature placer at http://127.0.0.1:3456
```
