# node-pades

Zero-dependency Node.js TypeScript library for signing and verifying **PAdES** (**B-B**, **B-T**, **B-LT**, **B-LTA**) PDFs. See the [standards matrix](#standards--interoperability-matrix) for supported features and the [validation evidence](#validation-evidence) for what independent tools check.

## Installation

```bash
npm install node-pades
```

Requires Node.js `>= 20.0.0`. Ships dual **ESM + CJS** builds with full TypeScript declarations (`.d.ts` / `.d.cts`).

## Upgrading from 0.8.0 to 0.9.0

- **Validation results:** handle `NOT_YET_VALID` in exhaustive `EtsiSubIndication` switches and XML consumers. For a cryptographically valid signature with a verified signer chain, a trusted proof conclusively before signer certificate issuance yields `TOTAL_FAILED / NOT_YET_VALID`. A proof before ordinary intermediate CA revocation can instead preserve validity.
- **Strict revocation checks:** with `requireRevocationData: true`, supply evidence for the TSA and its intermediates as well as the signer chain. Missing evidence can leave `status` indeterminate even when `valid` is true. Refresh OCSP responses **before** `nextUpdate`, not at it.
- **Timestamp consumers:** use `timestamp.genTime` for the reported document timestamp time. Only a passing document timestamp exposes `bestSignatureTime`. With an explicit `validationDate`, a qualifying renewal and fresh issuer-signed OCSP can restore an expired TSA's original proof time. See [historical validation limits](#offline-eu-dss-interoperability).

## Upgrading from 0.7.0 to 0.8.0

- **Profile detection:** `adbe.pkcs7.detached` signatures can still pass verification but no longer report a PAdES Baseline level. Handle absent `detectedLevel` and `overallLevel` for non-Baseline and mixed documents. Use `status` for the validation decision.
- **Time and revocation:** a signature timestamp at or after revocation alone no longer establishes `TOTAL_FAILED / REVOKED`. Without sufficient proof, expect `INDETERMINATE / REVOKED_NO_POE`, not a valid signature. Handle the new `TIMESTAMP_ORDER_FAILURE` in exhaustive sub-indication switches. See [temporal validation](#offline-eu-dss-interoperability).
- **XML consumers:** select `MainIndication` under `SignatureValidationStatus`, not the first occurrence. Reports now include constraint results and evidence references when available. Unsigned PDFs still fail without a synthetic signature identifier. See [XML changes and status mappings](#offline-xml-validation).
- **PDF generation:** corrected PDF 1.7 extension declarations and PDF 1.x timestamp VRI keys affect newly generated revisions. Existing signatures do not need to be regenerated to use the verifier.

Node.js 20 remains the minimum. The [independent validation tools](#validation-evidence) are test-only; the package has no runtime dependencies.

## Features

- **All PAdES conformance levels**: `B-B`, `B-T` (RFC 3161), `B-LT` (`/DSS` + `/VRI` with `/TU` + per-certificate OCSP/CRL + configurable OCSP `CertID` SHA-1/SHA-2 & RFC 8954 Nonce + delegated OCSP responder recursion + AIA `caIssuers`), `B-LTA` (`DocTimeStamp` `/ETSI.RFC3161` + `extendLta()` archival renewal)
- **Stateless Two-Step Remote Signing (`prepareSignature` / `finalizeSignature`)**: built for **CSC API v2 (SCAL2)**, OTP/push approval flows, and multi-document batch signing across microservices with JSON-serializable `PreparedSignatureState`, SHA-256 PDF binding, deterministic `SignedAttributes` re-binding, `digestInfoDer` for PKCS#11, pre-TSA self-verification, and `partialPdf` recovery
- **Modern Cryptography (ETSI TS 119 312)**: RSA PKCS#1 v1.5, RSA-PSS (configurable `pssSaltLength`), ECDSA (NIST P-256/384/521 & Brainpool with automatic IEEE P1363 → DER normalization), **SHA-2 & SHA-3** (`sha256`, `sha384`, `sha512`, `sha3-256`, `sha3-384`, `sha3-512` across CMS, CRL, and OCSP), **Ed25519 & Ed448 (`SHAKE256`, RFC 8419)**, and both CMS `SignerInfo` v1 (`IssuerAndSerialNumber`) and v3 (`SubjectKeyIdentifier`)
- **ETSI EN 319 142-1 Table 1 Attributes & EN 319 142-2 Interop**: PAdES-EPES (`signaturePolicy` with `SPuri` & `SPUserNotice` + fail-closed unsigned `signaturePolicyStore` supporting OID/URI `SPDocSpecification` and raw/ASN.1 `SignPolicyInfo` digest verification), `commitmentType` (automatically suppressing `/Reason`), full `SignerAttributesV2` (`claimedRoles` + RFC 5755 `RoleSyntax` + `certifiedAttributesDer` + `signedAssertionsDer`), `includeContentTimestamp` / `contentTimestampTokenDer` (full TSA trust, `/DSS` revocation & temporal-order verification), `ESSCertIDv2` hash + `IssuerSerial` validation, RFC 5754 parameterless SHA-2/SHA-3 CMS `AlgorithmIdentifier`s, plus legacy `adbe.pkcs7.detached` signing and `adbe.pkcs7.sha1` verification
- **ISO 32000-1 / 2.0 Workflows**: true incremental updates (classic xref tables, PDF 1.5+ xref/object streams, hybrid xrefs, PDF 2.0 native), signing **pre-existing empty `/FT /Sig` template fields** in-place, `/DocMDP` (`P=1/2/3`), `/FieldMDP` + indirect `/Lock`, and optional `/VRI /TS` inspection
- **PDF/A-safe & Pan-EU Unicode Visible Signatures**: auto-detects PDF/A XMP (UTF-8 & UTF-16), emits device-independent `/CalRGB`/`/CalGray`, automatically embeds **Unicode Type0 / `CIDFontType2` + `/Identity-H` + `/ToUnicode` CMap** for non-WinAnsi scripts, flattens PNG alpha (`PLTE`/`tRNS`/RGBA), handles `/Rotate` (`90`/`180`/`270`), and supports frontend `origin: 'top-left'`, `units: 'percent'`, and image-only stamps
- **Hardened ETSI EN 319 102-1 & eIDAS Verification (`verifyPdf`)**: fail-closed trust (`trustedCertificates` or **ETSI TS 119 612 EU Trusted Lists** `trustedLists` with role-separated `CA/QC` vs `TSA/QTST`, `ServiceHistory`, `QualificationElement`/`CriteriaList` & `NotQualified`), 3-valued `status` (`TOTAL_PASSED` / `TOTAL_FAILED` / `INDETERMINATE`) + Table 5 `subIndication`, per-revision integrity diffing against shadow/overlay/DocMDP/FieldMDP attacks, reverse-order trusted `DocTimeStamp` POE (`bestSignatureTime`), bounded DFS chain validation with **RFC 5280 `NameConstraints`** (`dNSName`, `rfc822Name` incl. Subject DN `emailAddress`, normalized `directoryName`, `iPAddress`), **Base CRL + Delta CRL** (`removeFromCRL`, IDP `[0]` CDP matching), `CRLReason`, and eIDAS qualification (`QES` / `QSeal` / `AdES-QC` / `AdES`)
- **Enterprise Resilience & Turnkey Tooling**: built-in `createPemSigner()` (RSA, RSA-PSS, ECDSA, Ed25519/Ed448, encrypted keys with passphrase), **ETSI TS 119 102-2 XML Validation Reports** (`formatValidationReportXml()`), typed `PadesError` (`code`, `retryable`, `partialPdf`), injectable `fetchFn` & `lookupFn`, and built-in SSRF/redirect/size-limit hardening on HTTP TSA & revocation clients

## Standards & Interoperability Matrix

| Standard / Tool | Coverage |
| --- | --- |
| **ETSI EN 319 142-1** (PAdES Baseline) | `B-B`, `B-T`, `B-LT`, `B-LTA`, Table 1 attributes (`ESSCertIDv2` + `IssuerSerial`, `signaturePolicy` + `SPuri`/`SPUserNotice`, `signaturePolicyStore`, `commitmentType`, full `SignerAttributesV2`, `content-time-stamp`), `/DSS` + `/VRI` + `/VRI /TS`, `DocTimeStamp`, `extendLta()` |
| **ETSI EN 319 142-2** | `adbe.pkcs7.detached` signing & verification, `adbe.pkcs7.sha1` legacy verification |
| **ETSI EN 319 102-1 & TS 119 102-2** | 3-valued `status` + Table 5 `subIndication`, trusted POE, `formatValidationReportXml()` with [V1.4.1 schema and semantic checks](#offline-xml-validation) |
| **ETSI TS 119 612 & EN 319 412-5** | EU Trusted Lists (`parseEtsiTrustedList`, `ServiceHistory`, `QualificationElement`/`PolicySet`, `CA/QC` vs `TSA/QTST`) & `QCStatements` (`QES` / `QSeal` / `AdES-QC` / `AdES`) |
| **RFC 5280 / 6960 / 8954 / 3161** | `NameConstraints`, Base + Delta CRL (`removeFromCRL`, IDP `[0]` CDP matching), OCSP SHA-1/SHA-2 + Nonce, RFC 3161 TSA |
| **ISO 32000-1 / 2.0 & ISO 19005 (PDF/A)** | Classic xref + xref/object streams, `/DocMDP`, `/FieldMDP` + `/Lock`, [PDF/A preservation checks with veraPDF](#offline-pdfa-preservation), OpenSSL CMS verified in CI |

`detectedLevel` describes the Baseline profile of an `ETSI.CAdES.detached` signature, not its validation status. Adobe CMS signatures remain verifiable, but neither the API nor the XML report assigns them a Baseline level. With `adbe.pkcs7.detached`, `level` selects the signing steps only. `overallLevel` is the lowest common level across non-timestamp signatures and is absent for mixed Adobe/CAdES documents.

For PDF 1.7, CAdES uses ESIC level 2 and validation updates use ADBE level 8. Timestamp VRI keys include the full padded `/Contents` value on PDF 1.x. PDF 2.0 uses native validation structures.

### Validation evidence

The [CI workflow](.github/workflows/ci.yml) uses synthetic documents and an ephemeral PKI. The following counts are minimums, not a claim of exhaustive conformance. Each job requires a successful process and a [complete Vitest report](tests/require-passed.jq) with every reported case passing. A skipped test fails the job even if the count still exceeds the minimum.

| Suite | Minimum | Positive evidence | Negative control or limit |
| --- | ---: | --- | --- |
| [Core](tests/pades.test.ts), Node 20/22/24 | 60 | Signing, verification, incremental updates, VRI keys, PDF extensions | Modified content, invalid certificates and mixed Adobe/Baseline classifications |
| [Poppler / OpenSSL](tests/interop.ts) | 4 | Approval signatures at four levels and RFC 3161 archive token | Poppler does not establish trust; modified approval covered separately by DSS |
| [EU DSS](tests/dss.ts) | 54 | RSA and EC, OCSP and CRL, signer and TSA intermediates, multiple signatures, successive renewals with TSA change and reverse signing | Missing trust or evidence, revocation boundaries, expired TSA, historical OCSP coverage, modified approval under valid timestamps |
| [veraPDF](tests/verapdf.ts) | 12 | Same-profile preservation across 11 PDF/A profiles | Missing catalog metadata must fail the expected PDF/A-2 rule |
| [ETSI XML](tests/xml.ts) | 10 | Official TS 119 102-2 V1.4.1 XSD, digest and reference checks | Missing verdict, contradictory status and rejected certificate bindings |

These tests do not certify a real signer, establish Trusted List authenticity, assess every algorithm against ETSI TS 119 312 at a given date, or prove full compliance with every clause of the listed standards. For external validation, run the [development commands](#interactive-demos--development-scripts) after the respective setup steps. Compare case names and verdicts, not PDF bytes: certificates and times change on each run.

For a discrepancy, record the commit, tool versions, UTC time, policy, test name, synthetic PDF SHA-256, revision and signature, applicable requirement, expected and observed results. Keep only the affected case's sanitized diagnostic summary; never upload the PKI directory, keys or source documents.

## Quick Start: Local PEM Signer (3 lines)

```ts
import { readFileSync, writeFileSync } from 'node:fs';
import { createPemSigner, signPdf, verifyPdf, formatValidationReportXml } from 'node-pades';

const signer = createPemSigner({
    certificate: readFileSync('signer.crt', 'utf8'),
    privateKey: readFileSync('signer.key', 'utf8'),
    passphrase: process.env.KEY_PASSPHRASE, // optional
    certificateChain: [readFileSync('ca.crt', 'utf8')],
});

const signed = await signPdf(readFileSync('document.pdf'), { signer, level: 'B-B' });
const report = verifyPdf(signed, { trustedCertificates: [readFileSync('ca.crt', 'utf8')] });
const xmlReport = formatValidationReportXml(report, { documentName: 'document.pdf' });
writeFileSync('document-signed.pdf', signed);
```

See also runnable recipes in [`examples/`](./examples/): `two-step-otp-api.mjs`, `lta-renewal-cron.mjs`, `generate-demo.mjs`, and `visual-signer.mjs`.

## Quick Start: Single-Call Signing & Verification

```ts
import { readFileSync, writeFileSync } from 'node:fs';
import { signPdf, verifyPdf, type Signer } from 'node-pades';

const remoteSigner: Signer = {
    signatureAlgorithm: 'rsa-pkcs1v15', // or 'rsa-pss' | 'ecdsa' | 'ed25519' | 'ed448'
    async getCertificate() {
        return mySignerCertPemOrDer;
    },
    async getCertificateChain() {
        return [intermediateCaCertPem, rootCaCertPem];
    },
    async sign({ signedAttrsDer, digest, digestInfoDer, hashAlgorithm, signatureAlgorithm }) {
        // Send `signedAttrsDer`, `digest`, or `digestInfoDer` (PKCS#11 CKM_RSA_PKCS) to your HSM / KMS / QTSP
        return await callMyRemoteSigningApi({ digest, hashAlgorithm, signatureAlgorithm });
    },
};

const pdf = readFileSync('document-pdfa.pdf');

// PAdES B-LTA + PDF/A-safe signature using frontend top-left % coordinates
const signedPdf = await signPdf(pdf, {
    signer: remoteSigner,
    level: 'B-LTA',
    hashAlgorithm: 'sha256', // or 'sha384' | 'sha512' | 'sha3-256' | 'sha3-384' | 'sha3-512'
    subFilter: 'ETSI.CAdES.detached', // or 'adbe.pkcs7.detached' (EN 319 142-2)
    pdfA: true,
    docMdpPermission: 2,
    fieldMdp: { action: 'Include', fields: ['Amount', 'Date'] },
    commitmentType: 'proofOfApproval',
    signerAttributes: { claimedRoles: ['Legal Representative'] },
    includeContentTimestamp: true,
    location: 'Milan, IT',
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
        // Option B: PDF/A-safe Unicode vector text by providing a TrueType font:
        // fontData: readFileSync('Roboto-Regular.ttf'),
        // textLines: ['Digitally signed by Mario Rossi', 'Łódź / București'],
    },
});

writeFileSync('document-signed.pdf', signedPdf);

// Verify (fail-closed: pass trustedCertificates, or opt in to allowUntrusted: true for integrity-only)
const report = verifyPdf(signedPdf, {
    trustedCertificates: [rootCaCertPem],
    requireRevocationData: true, // enforce ETSI EN 319 102-1 revocation presence & freshness
});
console.log(report.valid, report.status, report.overallLevel, report.signatures);
```

## Stateless Two-Step Remote Signing (CSC API v2 / OTP / Batch)

Use `prepareSignature()` and `finalizeSignature()` when signing across HTTP requests or microservices (e.g. waiting for user OTP/push approval in CSC v2 SCAL2):

```ts
import { prepareSignature, finalizeSignature, PadesError } from 'node-pades';

// Phase 1 (e.g. POST /sign/prepare) — synchronous, no remote signer call
const { preparedPdf, state, toBeSigned } = prepareSignature(pdfBuffer, {
    certificate: userLeafCertDer,
    reserveTsaSpace: true,
    reason: 'Remote QES approval',
});

// Store `preparedPdf` in S3/object storage and `JSON.stringify(state)` in Redis/DB.
// Send `toBeSigned.digest` (and `toBeSigned.signatureAlgorithmOid` / `signatureAlgorithmParamsDer`)
// to CSC `credentials/authorize` + `signatures/signHash`.
// Note: for PureEdDSA (Ed25519 / Ed448), send `toBeSigned.signedAttrsDer` (PureEdDSA signs the message directly, not a pre-hash).

// Phase 2 (e.g. POST /sign/finalize on any pod)
try {
    const finalPdf = await finalizeSignature(preparedPdfFromStorage, savedState, {
        signatureValue: rawSignatureFromQtsp,
        certificateChain: chainFromQtsp,
        level: 'B-LTA',
        tsa: { url: 'https://tsa.example.com/tsp' },
        rejectRevoked: true,
    });
} catch (err) {
    if (err instanceof PadesError && err.partialPdf) {
        // Recover the already-signed B-T/B-LT PDF without asking the user for a new OTP
        saveFallbackPdf(err.partialPdf);
    }
    throw err;
}
```

## Upgrading & Archival Renewal (B-LT / B-LTA)

```ts
import { addLtv, addDocTimestamp, extendLta } from 'node-pades';

// Upgrade an existing B-T signature step by step
const withLtv = await addLtv(signedBtPdf, { revocationProvider });
const withLta = await addDocTimestamp(withLtv, { tsa: { url: 'https://tsa.example.com/tsp' } });

// Periodic PAdES B-LTA archival renewal (DSS for all signatures + prior DocTimeStamps -> new DocTimeStamp)
const renewed = await extendLta(withLta, {
    tsa: { url: 'https://tsa.example.com/tsp' },
    revocationProvider,
});
```

## Interactive Demos & Development Scripts

```bash
npm run typecheck   # TypeScript type checking
npm test            # Vitest suite (real OpenSSL PKI, Ed25519/Ed448, SHA-3, CRL/OCSP, PDF/A, openssl cms -verify)
npm run test:interop # PDF signature interoperability across B-B/B-T/B-LT/B-LTA samples
npm run build       # Dual ESM + CJS + DTS build in dist/
npm run demo        # Generate a sample multi-signed PAdES B-LTA PDF in demo-output/
npm run demo:ui     # Launch local interactive visual signature placer at http://127.0.0.1:3456
```

Poppler (`pdfsig`) checks the approval signature in each generated PDF without checking certificate trust or revocation. OpenSSL verifies the B-LTA document timestamp against the test CA. These checks do not independently validate the embedded signature timestamp, DSS revocation evidence or full ETSI profile conformance.

### Offline XML validation

After `npm ci`, use `curl`, `unzip` and `xmllint` (`libxml2-utils` on Ubuntu):

```bash
npm run xml:setup # Download the official ETSI schema and exact ETSI/W3C imports
npm run test:xml  # Recheck hashes, validate offline and compare report content with signed PDFs
```

The suite uses the unmodified [ETSI TS 119 102-2 V1.4.1 schema](https://www.etsi.org/deliver/etsi_ts/119100_119199/11910202/01.04.01_60/ts_11910202v010401p0.zip), a local XML catalog and `xmllint --nonet`. A missing main indication must fail schema validation. A contradictory but schema-valid status must fail the separate semantic check.

`verifyPdf` now includes optional `reportEvidence` on signature details and `tokenDigest` on timestamps. They contain digests rather than document, token or certificate bytes. The XML identifies certificates and timestamps by SHA-256 digest, records document and signature digests with algorithm OIDs, and reports integrity, cryptographic verification and available chain decisions. Older results without this evidence cannot produce the same detail.

Consumers should select the main verdict under `SignatureValidationStatus`, not the first `MainIndication` anywhere in the XML: individual constraints also have indications. `GENERIC` and `OUT_OF_BOUNDS_NOT_REVOKED` use the V1.4.1 `CUSTOM` URI with the original code in `urn:node-pades:sub-indication`. Unsigned documents produce `TOTAL_FAILED / FORMAT_FAILURE` without a synthetic signature identifier. These checks cover the tested fields, not exhaustive reporting of all signature attributes, constraints or validation objects.

For document timestamps, a mismatched ESS certificate reference now yields `FORMAT_FAILURE` rather than `HASH_FAILURE`. A digest mismatch yields `HASH_FAILURE`, while a failed TSA signature check yields `SIG_CRYPTO_FAILURE`.
CMS algorithm or key policy rejection before signature verification yields `INDETERMINATE / CRYPTO_CONSTRAINTS_FAILURE`, not a failed cryptographic check.

### Offline PDF/A preservation

Use a JDK 21, `curl` and `unzip` after `npm ci`. These tools are not runtime dependencies.

```bash
npm run verapdf:setup # Fetch and verify veraPDF Greenfield 1.30.4 and Noto Sans
npm run test:verapdf  # Validate local synthetic samples offline, without a GUI
```

The test uses the [veraPDF CLI](https://verapdf.org/software/) and [Noto Sans Regular (SIL OFL 1.1)](https://github.com/notofonts/noto-fonts/blob/ffebf8c1ee449e544955a7e813c54f9b73848eac/LICENSE). Neither is shipped in the npm package.

| Explicit veraPDF profiles | Signed samples checked against the same profile as the original |
| --- | --- |
| 1a, 1b | B-B invisible, embedded Unicode text, flattened RGBA image; B-T invisible |
| 2a, 2b, 2u, 3a, 3b, 3u, 4, 4e, 4f | Same cases plus incremental B-LT, B-LTA and archival renewal |

Each positive report must have zero failed rules and checks. A PDF/A-2b sample missing catalog metadata must fail ISO 19005-2:2011 clause 6.6.2.1, test 1. `verifyPdf` separately checks the signatures. These are preservation tests on minimal fixtures, not certification of arbitrary documents, accessibility or visual fidelity. `pdfA: true` controls signature appearance; it does not convert ordinary PDFs into PDF/A.

### Offline EU DSS interoperability

When both content and signature timestamps are present, the latter must be demonstrably later (RFC 3161 §2.4.2). The verifier uses ordered tokens signed by the same TSA certificate or a separation greater than the sum of both declared accuracies. Without proof of ordering, an otherwise passing signature returns `INDETERMINATE / TIMESTAMP_ORDER_FAILURE`.

Revocation comparisons retain fractional seconds and use the declared accuracy to bound each proof: the latest possible signature or document timestamp must precede revocation, or the earliest possible content timestamp must follow it. Overlapping bounds do not establish either conclusion. Without a declared accuracy the revocation comparison uses the token's generation time.

The independent [EU DSS](https://ec.europa.eu/digital-building-blocks/sites/display/DIGITAL/Digital+Signature+Service+-+DSS) 6.5.1 suite requires a JDK 21, Maven 3.9 and OpenSSL for development only. After `npm ci`:

```bash
npm run dss:setup  # Download test dependencies from Maven Central
npm run test:dss   # Check the exact JAR set and SHA-256 hashes, compile and run offline
```

The tests use an ephemeral local CA and TSA, not EU Trusted Lists or an online validation service. They compare per-signature reports for RSA (classic PDF) and ECDSA (object streams) at all four Baseline levels, multi-signing, embedded CRL and OCSP evidence, timestamp coverage and archival renewal. OpenSSL checks signature timestamps. The reverse test verifies a DSS-generated B-B signature with node-pades.

For positive B-B/B-T samples DSS receives a local CRL; node-pades does not require embedded revocation data there. B-LT/B-LTA rely on embedded evidence only. Modified content must fail even under a valid document timestamp. An unrelated trust anchor yields `INDETERMINATE`. With required but missing revocation evidence, DSS reports `CERTIFICATE_CHAIN_GENERAL_FAILURE` and node-pades `TRY_LATER`. Passing this matrix is not ETSI certification.

For a revoked signer, a trusted signature or document timestamp proves the signature existed **by** that time, not when it was created. At or after revocation this alone yields `INDETERMINATE / REVOKED_NO_POE`. A validated signed content timestamp strictly after revocation proves `TOTAL_FAILED / REVOKED`. A trusted proof strictly before revocation can preserve validity for non-compromise revocations, subject to the remaining checks ([ETSI EN 319 102-1 V1.4.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/en_31910201v010401p.pdf), §§5.3.4 and 5.5.4).

**Signer chain validation:** with an explicit `validationDate`, an earlier trusted proof can also resolve ordinary revocation of an intermediate in the verified signer chain (§5.5.4 step 4(a)). The proof interval must fall within the non-root certificates' validity periods and end strictly before revocation. This does not establish a separate proof of existence for revocation data in past signature validation.

With `requireRevocationData: true`, missing or `unknown` OCSP evidence without a usable alternative for a content or signature timestamp's TSA or intermediate normally prevents `TOTAL_PASSED` (`INDETERMINATE / TRY_LATER`). As in 0.8.0, the chain coverage check does not require evidence for certificates carrying `id-pkix-ocsp-nocheck`. It still checks available evidence. Check `status`, not just `valid`: cryptographic integrity can still hold. A document timestamp exposes `bestSignatureTime` only when it passes validation; `timestamp.genTime` remains the reported token time.

The TSA tests compare the approval verdict and individual timestamp verdicts separately, before and after adding a document timestamp from the same TSA. DSS 6.5.1 can accept the approval while reporting an indeterminate timestamp. With OCSP expiring at T+20 seconds, DSS accepts timestamps at T and T+10 in these samples, whereas strict node-pades reports `REVOCATION_OUT_OF_BOUNDS_NO_POE` at the explicit validation date T+60.

The renewal tests check the original B-LTA revision and two renewals, switching TSA at the first renewal. OpenSSL verifies each document timestamp over its own byte ranges at issuance. Adding the new TSA's missing OCSP response at the second renewal lets both validators validate the earlier timestamp in the updated PDF. It does not change the earlier PDF or repair a modified approval.

**Historical TSA validation:** with `requireRevocationData: true` and an explicit `validationDate`, node-pades can recover an expired TSA's original timestamps. A trusted document timestamp must cover the earlier revision. Both tokens must declare RFC 3161 accuracy. The renewal's full accuracy interval must follow the original token's interval and end strictly before TSA expiry. An overlapping renewal does not prevent a later qualifying one from establishing proof. The original `bestSignatureTime` can then be restored without changing `validationTime` or hiding `expiredAtValidationTime`.

This recovery is limited to a TSA directly issued by an explicit trust anchor, with a verified `good` OCSP response signed by that issuer. `thisUpdate` must fall within the TSA certificate lifetime, `producedAt` must precede validation and `nextUpdate` must still be in the future. The renewal proves the token existed, not that a later OCSP response already existed. This is not general past validation of intermediate chains, delegated responders or CRLs. Leave `allowExpiredCertificates` and `allowWeakAlgorithms` disabled.

Ten historical cases compare two DSS policies on identical PDFs. With a trusted renewal before TSA expiry and a still-fresh OCSP response, both policies recover the original timestamps even when the response is added after expiry or after the last timestamp. Without that renewal or without the response, the original timestamps remain indeterminate even though DSS accepts the approval.

These are not equivalent freshness policies. For the TSA signing certificate, the pinned DSS default sets `RevocationFreshness` to `IGNORE` and has no `RevocationFreshnessNextUpdate` constraint. In two samples with `nextUpdate` at T+60 seconds, the standalone DSS freshness check passes at T+48 hours+5 seconds and DSS reports that same control time for the original timestamps. This does not establish that expired OCSP responses satisfy strict node-pades validation.

The second policy removes the fixed-age rule for the TSA signing certificate and sets `RevocationFreshnessNextUpdate` to `FAIL`. DSS recovers the original timestamps one second before `nextUpdate`. At equality and one second later, both basic and archive validation of those timestamps return `INDETERMINATE / TRY_LATER`, with no reported sliding control time. The approval still passes, but its earliest proof moves from T to the trusted renewal at T+20 seconds.

**OCSP freshness:** when present, `nextUpdate` must be strictly later than the reference time ([RFC 6960 §3.2](https://www.rfc-editor.org/rfc/rfc6960#section-3.2)). With `requireRevocationData: true`, node-pades treats equality as stale. On the same B-LTA PDF with a still-valid TSA, verification passes 1 ms before `nextUpdate`. At equality and 1 ms later, both the approval and document timestamp report `INDETERMINATE / REVOCATION_OUT_OF_BOUNDS_NO_POE` without a trusted proof time. The default permissive verdict and CRL comparison are unchanged.

With a signature timestamp at T and validation at T+60 seconds, both validators accept the test case revoked at T+1 second (CRL or OCSP) and return `INDETERMINATE / REVOKED_CA_NO_POE` at T. For the same T+1 case with ±2 seconds of uncertainty or `cACompromise`, node-pades remains indeterminate even though DSS 6.5.1 accepts these samples. Missing CA evidence in strict mode gives `TRY_LATER` vs DSS `CERTIFICATE_CHAIN_GENERAL_FAILURE`.
