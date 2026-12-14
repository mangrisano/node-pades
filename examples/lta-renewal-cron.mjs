/**
 * Recipe: Scheduled PAdES B-LTA Archival Renewal (`extendLta`)
 *
 * Re-embeds fresh /DSS validation data (OCSP/CRL + certificates for all prior signatures
 * and DocTimeStamps) and appends a new RFC 3161 archival DocTimeStamp before the previous
 * TSA certificate expires.
 *
 * Usage:
 *   node examples/lta-renewal-cron.mjs input.pdf output-renewed.pdf https://freetsa.org/tsr
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { extendLta, verifyPdf } from '../dist/index.js';

const [, , inputPath, outputPath, tsaUrl] = process.argv;
if (!inputPath || !outputPath || !tsaUrl) {
    console.error('Usage: node examples/lta-renewal-cron.mjs <input.pdf> <output.pdf> <tsa-url>');
    process.exit(1);
}

const pdf = readFileSync(inputPath);
const renewed = await extendLta(pdf, {
    tsa: { url: tsaUrl },
    hashAlgorithm: 'sha256',
    strictLtv: true,
});

writeFileSync(outputPath, renewed);
const report = verifyPdf(renewed, { allowUntrusted: true });
console.log(`Renewed ${outputPath}: level=${report.overallLevel}, signatures=${report.signatures.length}`);
