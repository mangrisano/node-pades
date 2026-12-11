import { createHash } from 'node:crypto';
import { parseCertificate } from '../asn1/x509.js';
import { buildPadesCms } from '../cms/builder.js';
import { parseCmsSignedData, verifyTimestampToken } from '../cms/parser.js';
import {
    appendDssIncrementalUpdate,
    extractSignedBytes,
    injectSignatureIntoPreparedPdf,
    prepareIncrementalSignature,
    type VriEntryInput,
} from '../pdf/incremental.js';
import {
    collectAllFieldNames,
    extractExistingSignatures,
    parsePdfDocument,
} from '../pdf/parser.js';
import { HttpRevocationProvider } from '../revocation/client.js';
import { resolveTsaClient } from '../tsp/client.js';
import type {
    AddDocTimestampOptions,
    AddLtvOptions,
    PadesLevel,
    SignPdfOptions,
    ValidationDataBundle,
} from './types.js';

const DEFAULT_SIGNATURE_LENGTH = 16384;
const DEFAULT_DOC_TIMESTAMP_LENGTH = 12288;

/**
 * Signs a PDF buffer according to ETSI EN 319 142-1 (PAdES B-B, B-T, B-LT, B-LTA).
 * Supports incremental multi-signing, visible signatures, and custom asynchronous signers.
 */
export async function signPdf(pdf: Buffer, options: SignPdfOptions): Promise<Buffer> {
    const level: PadesLevel = options.level ?? 'B-B';
    const hashAlgorithm = options.hashAlgorithm ?? 'sha256';
    const signatureLength = options.signatureLength ?? DEFAULT_SIGNATURE_LENGTH;

    const needsTsa = level === 'B-T' || level === 'B-LT' || level === 'B-LTA';
    const tsaClient = resolveTsaClient(options.tsa);
    if (needsTsa && !tsaClient) {
        throw new Error(`PAdES level "${level}" requires options.tsa (TsaClient or HttpTsaOptions)`);
    }

    // Determine unique signature field name across ALL AcroForm fields (safe for incremental multi-signing)
    const parsedDoc = parsePdfDocument(pdf);
    const existingNames = collectAllFieldNames(parsedDoc);
    const fieldName = resolveUniqueFieldName(options.fieldName, existingNames, 'Signature');

    // Inspect signer certificate early for default visible signature text if needed
    const signerCert = parseCertificate(await options.signer.getCertificate());
    const signingDate = options.signingDate ?? new Date();
    const defaultVisibleLines = buildDefaultVisibleTextLines(
        options.name ?? extractCommonName(signerCert.subject),
        signingDate,
        options.reason,
        options.location,
    );

    // 1. Prepare incremental update with placeholder /ByteRange and /Contents
    const prepared = prepareIncrementalSignature(pdf, {
        type: 'Sig',
        subFilter: 'ETSI.CAdES.detached',
        fieldName,
        signatureLength,
        reason: options.reason,
        location: options.location,
        contactInfo: options.contactInfo,
        name: options.name,
        signingDate,
        visible: options.visible,
        defaultVisibleTextLines: defaultVisibleLines,
        docMdpPermission: options.docMdpPermission,
        pdfA: options.pdfA,
    });

    // 2. Compute document digest over /ByteRange
    const signedBytes = extractSignedBytes(prepared.buffer, prepared.byteRange);
    const documentDigest = createHash(hashAlgorithm).update(signedBytes).digest();

    // 3. Build CAdES/PAdES CMS SignedData (with optional RFC 3161 signature timestamp for B-T+)
    const cmsResult = await buildPadesCms({
        documentDigest,
        hashAlgorithm,
        signer: options.signer,
        signerIdentifier: options.signerIdentifier,
        getSignatureTimestamp:
            needsTsa && tsaClient
                ? async (signatureValue: Buffer) => {
                      const sigDigest = createHash(hashAlgorithm).update(signatureValue).digest();
                      const tokenDer = await tsaClient.getTimestampToken(sigDigest, hashAlgorithm);
                      const check = verifyTimestampToken(tokenDer, sigDigest, {
                          isPreHashed: true,
                          expectedHashAlgorithm: hashAlgorithm,
                      });
                      if (!check.valid) {
                          throw new Error(`TSA returned an invalid signature timestamp token: ${check.error}`);
                      }
                      return tokenDer;
                  }
                : undefined,
    });

    // 4. Inject CMS DER into /Contents placeholder
    let signedPdf = injectSignatureIntoPreparedPdf(prepared, cmsResult.cmsDer);

    // 5. PAdES B-LT / B-LTA: embed validation data in /DSS + /VRI incremental update
    if (level === 'B-LT' || level === 'B-LTA') {
        signedPdf = await addLtv(signedPdf, {
            revocationProvider: options.revocationProvider,
            extraValidationData: options.extraValidationData,
        });
    }

    // 6. PAdES B-LTA: append Document Time-Stamp (/Type /DocTimeStamp, /SubFilter /ETSI.RFC3161)
    if (level === 'B-LTA' && tsaClient) {
        signedPdf = await addDocTimestamp(signedPdf, {
            tsa: tsaClient,
            hashAlgorithm,
            signatureLength: Math.min(signatureLength, DEFAULT_DOC_TIMESTAMP_LENGTH),
        });
    }

    return signedPdf;
}

/**
 * Adds or updates Long-Term Validation (/DSS + /VRI) data for all signatures in a PDF
 * according to ETSI EN 319 142-1 §5.4.2 (PAdES B-LT).
 */
export async function addLtv(pdf: Buffer, options: AddLtvOptions = {}): Promise<Buffer> {
    const doc = parsePdfDocument(pdf);
    const signatures = extractExistingSignatures(doc);
    const provider = options.revocationProvider ?? new HttpRevocationProvider();

    const allCertsMap = new Map<string, Buffer>();
    const allOcspsMap = new Map<string, Buffer>();
    const allCrlsMap = new Map<string, Buffer>();
    const vriEntries: VriEntryInput[] = [];

    const addUnique = (map: Map<string, Buffer>, buf: Buffer): void => {
        const key = createHash('sha256').update(buf).digest('hex');
        if (!map.has(key)) map.set(key, buf);
    };

    for (const sig of signatures) {
        const sigCertsDer: Buffer[] = [];
        try {
            const cms = parseCmsSignedData(sig.contentsDer);
            for (const c of cms.certificates) {
                sigCertsDer.push(c.rawDer);
            }
            // Also include TSA certificates from signatureTimeStampToken (ETSI EN 319 142-1 B-LT)
            if (cms.signerInfo.signatureTimestampTokenDer) {
                try {
                    const tsaCms = parseCmsSignedData(cms.signerInfo.signatureTimestampTokenDer);
                    for (const c of tsaCms.certificates) {
                        sigCertsDer.push(c.rawDer);
                    }
                } catch {
                    // Ignore unparseable timestamp token
                }
            }
        } catch {
            continue;
        }

        // Merge with extra certs so issuer lookup succeeds if chain wasn't fully embedded
        const extraCerts = options.extraValidationData?.certs ?? [];
        const lookupCerts = deduplicateBuffers([...sigCertsDer, ...extraCerts]);
        const collected = await provider.collectValidationData(lookupCerts);

        const sigOcsps = deduplicateBuffers([
            ...collected.ocsps,
            ...(options.extraValidationData?.ocsps ?? []),
        ]);
        const sigCrls = deduplicateBuffers([
            ...collected.crls,
            ...(options.extraValidationData?.crls ?? []),
        ]);
        const sigCerts = deduplicateBuffers([...collected.certs, ...lookupCerts]);

        for (const c of sigCerts) addUnique(allCertsMap, c);
        for (const o of sigOcsps) addUnique(allOcspsMap, o);
        for (const r of sigCrls) addUnique(allCrlsMap, r);

        // VRI key = uppercase SHA-1 of the signature's /Contents DER bytes (ETSI EN 319 142-1 §5.4.2.2)
        const vriKey = createHash('sha1').update(sig.contentsDer).digest('hex').toUpperCase();
        vriEntries.push({
            vriKey,
            certs: sigCerts,
            ocsps: sigOcsps,
            crls: sigCrls,
        });
    }

    // Ensure extraValidationData is included even if there were no signatures parsed
    for (const c of options.extraValidationData?.certs ?? []) addUnique(allCertsMap, c);
    for (const o of options.extraValidationData?.ocsps ?? []) addUnique(allOcspsMap, o);
    for (const r of options.extraValidationData?.crls ?? []) addUnique(allCrlsMap, r);

    const bundle: ValidationDataBundle = {
        certs: [...allCertsMap.values()],
        ocsps: [...allOcspsMap.values()],
        crls: [...allCrlsMap.values()],
    };

    return appendDssIncrementalUpdate(pdf, bundle, vriEntries);
}

/**
 * Appends an RFC 3161 Document Time-Stamp (/Type /DocTimeStamp, /SubFilter /ETSI.RFC3161)
 * to a PDF for PAdES B-LTA archival longevity (ETSI EN 319 142-1 §5.4.3).
 */
export async function addDocTimestamp(
    pdf: Buffer,
    options: AddDocTimestampOptions,
): Promise<Buffer> {
    const tsaClient = resolveTsaClient(options.tsa);
    if (!tsaClient) {
        throw new Error('addDocTimestamp requires a valid TSA client or HttpTsaOptions');
    }

    const hashAlgorithm = options.hashAlgorithm ?? 'sha256';
    const signatureLength = options.signatureLength ?? DEFAULT_DOC_TIMESTAMP_LENGTH;

    const parsedDoc = parsePdfDocument(pdf);
    const existingNames = collectAllFieldNames(parsedDoc);
    const fieldName = resolveUniqueFieldName(options.fieldName, existingNames, 'DocTimeStamp');

    const prepared = prepareIncrementalSignature(pdf, {
        type: 'DocTimeStamp',
        subFilter: 'ETSI.RFC3161',
        fieldName,
        signatureLength,
    });

    const signedBytes = extractSignedBytes(prepared.buffer, prepared.byteRange);
    const digest = createHash(hashAlgorithm).update(signedBytes).digest();
    const timestampTokenDer = await tsaClient.getTimestampToken(digest, hashAlgorithm);
    const check = verifyTimestampToken(timestampTokenDer, digest, {
        isPreHashed: true,
        expectedHashAlgorithm: hashAlgorithm,
    });
    if (!check.valid) {
        throw new Error(`TSA returned an invalid DocTimeStamp token: ${check.error}`);
    }

    return injectSignatureIntoPreparedPdf(prepared, timestampTokenDer);
}

function resolveUniqueFieldName(
    requested: string | undefined,
    existing: Set<string>,
    prefix: string,
): string {
    if (requested !== undefined) {
        if (requested.trim().length === 0 || requested.includes('.')) {
            throw new Error(`Invalid signature fieldName "${requested}": must be non-empty and must not contain "."`);
        }
        if (existing.has(requested)) {
            throw new Error(`Signature fieldName "${requested}" already exists in the PDF AcroForm`);
        }
        return requested;
    }
    let i = 1;
    while (existing.has(`${prefix}${i}`)) {
        i++;
    }
    return `${prefix}${i}`;
}

function extractCommonName(subject: string): string {
    const match = /(?:^|[\n,])\s*CN\s*=\s*([^\n,]+)/.exec(subject);
    return match ? match[1]!.trim() : subject.split('\n')[0] ?? 'Signer';
}

function buildDefaultVisibleTextLines(
    signerName: string,
    date: Date,
    reason?: string,
    location?: string,
): string[] {
    const lines = [`Digitally signed by ${signerName}`, `Date: ${date.toISOString()}`];
    if (reason) lines.push(`Reason: ${reason}`);
    if (location) lines.push(`Location: ${location}`);
    return lines;
}

function deduplicateBuffers(buffers: Buffer[]): Buffer[] {
    const seen = new Set<string>();
    const out: Buffer[] = [];
    for (const buf of buffers) {
        const key = createHash('sha256').update(buf).digest('hex');
        if (!seen.has(key)) {
            seen.add(key);
            out.push(buf);
        }
    }
    return out;
}
