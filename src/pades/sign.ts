import { createHash } from 'node:crypto';
import type { CmsHashAlgorithmName, HashAlgorithmName } from '../asn1/oids.js';
import { parseCertificate, type ParsedCertificate } from '../asn1/x509.js';
import { assemblePadesCms, preparePadesSignedAttrs } from '../cms/builder.js';
import { computeCmsDigest, parseCmsSignedData, verifyTimestampToken } from '../cms/parser.js';
import { PadesError } from '../errors.js';
import {
    appendDssIncrementalUpdate,
    extractSignedBytes,
    injectSignatureIntoPreparedPdf,
    isPdf20Document,
    prepareIncrementalSignature,
    type VriEntryInput,
} from '../pdf/incremental.js';
import {
    collectAllFieldNames,
    extractDssInfo,
    extractDssStreams,
    extractExistingSignatures,
    findEmptySignatureField,
    parsePdfDocument,
} from '../pdf/parser.js';
import { HttpRevocationProvider } from '../revocation/client.js';
import { verifyCrlForCertificate, verifyOcspForCertificate } from '../revocation/verify.js';
import { resolveTsaClient } from '../tsp/client.js';
import type {
    AddDocTimestampOptions,
    AddLtvOptions,
    ExtendLtaOptions,
    FinalizeSignatureOptions,
    PadesLevel,
    PreparedSignatureState,
    PrepareSignatureOptions,
    PrepareSignatureResult,
    SignPdfOptions,
    ValidationDataBundle,
} from './types.js';

const DEFAULT_SIGNATURE_LENGTH = 16384;
const DEFAULT_DOC_TIMESTAMP_LENGTH = 12288;

/**
 * Phase 1 of two-step stateless signing (for CSC API v2 SCAL2, OTP/push remote signing, and batch signing):
 * prepares the PDF incremental update, patches `/ByteRange`, builds deterministic PAdES `SignedAttributes`,
 * and returns the prepared PDF, JSON-serializable `state`, and `toBeSigned` hashes without calling any remote signer.
 */
export function prepareSignature(pdf: Buffer, options: PrepareSignatureOptions): PrepareSignatureResult {
    const signerCert = parseCertificate(options.certificate);
    // RFC 8419: Ed25519 uses SHA-512; Ed448 uses SHAKE256 (64-byte)
    const keyType = signerCert.x509.publicKey.asymmetricKeyType;
    const isEd25519 =
        options.signatureAlgorithm === 'ed25519' ||
        (!options.signatureAlgorithm && keyType === 'ed25519');
    const isEd448 =
        options.signatureAlgorithm === 'ed448' ||
        (!options.signatureAlgorithm && keyType === 'ed448');
    const hashAlgorithm: CmsHashAlgorithmName = isEd448
        ? 'shake256'
        : options.hashAlgorithm ?? (isEd25519 ? 'sha512' : 'sha256');
    const subFilter = options.subFilter ?? 'ETSI.CAdES.detached';
    const signatureLength = options.signatureLength ?? DEFAULT_SIGNATURE_LENGTH;
    const signerIdentifier = options.signerIdentifier ?? 'issuerAndSerialNumber';

    const parsedDoc = parsePdfDocument(pdf);
    const existingNames = collectAllFieldNames(parsedDoc);
    // Permit targeting an existing EMPTY /FT /Sig field; reject already-signed or non-signature collisions
    const isExistingEmptySig =
        options.fieldName !== undefined &&
        findEmptySignatureField(parsedDoc, options.fieldName) !== undefined;
    const fieldName = isExistingEmptySig
        ? options.fieldName!
        : resolveUniqueFieldName(options.fieldName, existingNames, 'Signature');

    const minEstimatedCmsSize = signerCert.rawDer.length + (options.reserveTsaSpace ? 2048 : 512);
    if (signatureLength < minEstimatedCmsSize) {
        throw new PadesError(
            `Reserved signatureLength (${signatureLength} bytes) is too small for the signer certificate and CMS envelope ` +
                `(need at least ~${minEstimatedCmsSize} bytes). Increase options.signatureLength before signing.`,
            { code: 'PLACEHOLDER_OVERFLOW' },
        );
    }

    const signingDate = options.signingDate ?? new Date();
    // ETSI EN 319 142-1 Table 1: /Reason SHALL NOT be present when commitment-type-indication is used
    const effectiveReason = options.commitmentType ? undefined : options.reason;
    const defaultVisibleLines = buildDefaultVisibleTextLines(
        options.name ?? extractCommonName(signerCert.subject),
        signingDate,
        effectiveReason,
        options.location,
    );

    const prepared = prepareIncrementalSignature(pdf, {
        type: 'Sig',
        subFilter,
        fieldName,
        signatureLength,
        reason: effectiveReason,
        location: options.location,
        contactInfo: options.contactInfo,
        name: options.name,
        signingDate,
        visible: options.visible,
        defaultVisibleTextLines: defaultVisibleLines,
        docMdpPermission: options.docMdpPermission,
        fieldMdp: options.fieldMdp,
        pdfA: options.pdfA,
    });

    const signedBytes = extractSignedBytes(prepared.buffer, prepared.byteRange);
    const documentDigest = computeCmsDigest(hashAlgorithm, signedBytes);

    const cmsPrep = preparePadesSignedAttrs({
        documentDigest,
        hashAlgorithm,
        signerCert,
        signatureAlgorithm: options.signatureAlgorithm,
        pssSaltLength: options.pssSaltLength,
        signaturePolicy: options.signaturePolicy,
        commitmentType: options.commitmentType,
        signerAttributes: options.signerAttributes,
        contentTimestampTokenDer: options.contentTimestampTokenDer,
    });

    const preparedPdfSha256 = createHash('sha256').update(prepared.buffer).digest('hex');

    const state: PreparedSignatureState = {
        version: 1,
        preparedPdfSha256,
        byteRange: prepared.byteRange,
        contentsHexStart: prepared.contentsHexStart,
        contentsHexLength: prepared.contentsHexLength,
        signatureLength: prepared.signatureLength,
        hashAlgorithm,
        signatureAlgorithm: cmsPrep.signatureAlgorithm,
        signerIdentifier,
        pssSaltLength: cmsPrep.pssSaltLength,
        signaturePolicy: options.signaturePolicy
            ? {
                  oid: options.signaturePolicy.oid,
                  hashAlgorithm: options.signaturePolicy.hashAlgorithm ?? 'sha256',
                  hashValueBase64: options.signaturePolicy.hashValue.toString('base64'),
                  qualifierUri: options.signaturePolicy.qualifierUri,
                  userNotice: options.signaturePolicy.userNotice,
              }
            : undefined,
        commitmentType: options.commitmentType,
        signerAttributes: options.signerAttributes
            ? {
                  claimedRoles: options.signerAttributes.claimedRoles,
                  certifiedAttributesDerBase64: options.signerAttributes.certifiedAttributesDer?.map((b) =>
                      b.toString('base64'),
                  ),
                  signedAssertionsDerBase64: options.signerAttributes.signedAssertionsDer?.map((b) =>
                      b.toString('base64'),
                  ),
              }
            : undefined,
        contentTimestampTokenDerBase64: options.contentTimestampTokenDer?.toString('base64'),
        signerCertDerBase64: signerCert.rawDer.toString('base64'),
        signedAttrsSetDerBase64: cmsPrep.signedAttrsSetDer.toString('base64'),
        signedAttrsImplicit0Base64: cmsPrep.signedAttrsImplicit0.toString('base64'),
        documentDigestBase64: documentDigest.toString('base64'),
    };

    return {
        preparedPdf: prepared.buffer,
        state,
        toBeSigned: {
            signedAttrsDer: cmsPrep.signedAttrsSetDer,
            digest: cmsPrep.digest,
            digestInfoDer: cmsPrep.digestInfoDer,
            hashAlgorithm,
            signatureAlgorithm: cmsPrep.signatureAlgorithm,
            signatureAlgorithmOid: cmsPrep.signatureAlgorithmOid,
            signatureAlgorithmParamsDer: cmsPrep.signatureAlgorithmParamsDer,
        },
    };
}

/**
 * Phase 2 of two-step stateless signing: verifies `preparedPdf` integrity against `state`,
 * assembles and self-verifies the CMS SignedData using the remotely produced `signatureValue`,
 * injects it into `/Contents`, and optionally upgrades to PAdES B-T / B-LT / B-LTA.
 */
export async function finalizeSignature(
    preparedPdf: Buffer,
    state: PreparedSignatureState,
    options: FinalizeSignatureOptions,
): Promise<Buffer> {
    if (!state || state.version !== 1) {
        throw new PadesError('Unsupported or invalid PreparedSignatureState', {
            code: 'CONFIGURATION_ERROR',
        });
    }

    const actualSha256 = createHash('sha256').update(preparedPdf).digest('hex');
    if (actualSha256 !== state.preparedPdfSha256) {
        throw new PadesError(
            'Prepared PDF SHA-256 digest does not match PreparedSignatureState (wrong or corrupted PDF buffer)',
            { code: 'INVALID_PDF' },
        );
    }

    // Strictly re-validate state geometry and placeholder bytes against preparedPdf (prevents state tampering)
    if (
        !Array.isArray(state.byteRange) ||
        state.byteRange.length !== 4 ||
        !Number.isInteger(state.signatureLength) ||
        state.signatureLength <= 0 ||
        state.contentsHexLength !== state.signatureLength * 2 ||
        state.byteRange[0] !== 0 ||
        state.byteRange[1] !== state.contentsHexStart - 1 ||
        state.byteRange[2] !== state.contentsHexStart + state.contentsHexLength + 1 ||
        state.byteRange[2] + state.byteRange[3] !== preparedPdf.length ||
        state.contentsHexStart < 1 ||
        preparedPdf[state.contentsHexStart - 1] !== 0x3c || // '<'
        preparedPdf[state.contentsHexStart + state.contentsHexLength] !== 0x3e // '>'
    ) {
        throw new PadesError('PreparedSignatureState offsets/ByteRange do not match preparedPdf placeholder', {
            code: 'INVALID_PDF',
        });
    }
    for (let i = state.contentsHexStart; i < state.contentsHexStart + state.contentsHexLength; i++) {
        if (preparedPdf[i] !== 0x30) {
            throw new PadesError('PreparedSignatureState placeholder is not zero-filled in preparedPdf', {
                code: 'INVALID_PDF',
            });
        }
    }

    const level: PadesLevel = options.level ?? 'B-B';
    const needsTsa = level === 'B-T' || level === 'B-LT' || level === 'B-LTA';
    const tsaClient = resolveTsaClient(options.tsa);
    if (needsTsa && !tsaClient) {
        throw new PadesError(
            `PAdES level "${level}" requires options.tsa (TsaClient or HttpTsaOptions)`,
            { code: 'CONFIGURATION_ERROR' },
        );
    }

    const signerCert = parseCertificate(Buffer.from(state.signerCertDerBase64, 'base64'));
    // Re-bind SignedAttributes deterministically against preparedPdf ByteRange digest (prevents state tampering)
    const recomputedDocDigest = computeCmsDigest(
        state.hashAlgorithm,
        extractSignedBytes(preparedPdf, state.byteRange),
    );
    const recomputedCms = preparePadesSignedAttrs({
        documentDigest: recomputedDocDigest,
        hashAlgorithm: state.hashAlgorithm,
        signerCert,
        signatureAlgorithm: state.signatureAlgorithm,
        pssSaltLength: state.pssSaltLength,
        signaturePolicy: state.signaturePolicy
            ? {
                  oid: state.signaturePolicy.oid,
                  hashAlgorithm: state.signaturePolicy.hashAlgorithm,
                  hashValue: Buffer.from(state.signaturePolicy.hashValueBase64, 'base64'),
                  qualifierUri: state.signaturePolicy.qualifierUri,
                  userNotice: state.signaturePolicy.userNotice,
              }
            : undefined,
        commitmentType: state.commitmentType,
        signerAttributes: state.signerAttributes
            ? {
                  claimedRoles: state.signerAttributes.claimedRoles,
                  certifiedAttributesDer: state.signerAttributes.certifiedAttributesDerBase64?.map((s) =>
                      Buffer.from(s, 'base64'),
                  ),
                  signedAssertionsDer: state.signerAttributes.signedAssertionsDerBase64?.map((s) =>
                      Buffer.from(s, 'base64'),
                  ),
              }
            : undefined,
        contentTimestampTokenDer: state.contentTimestampTokenDerBase64
            ? Buffer.from(state.contentTimestampTokenDerBase64, 'base64')
            : undefined,
    });
    const signedAttrsImplicit0 = Buffer.from(state.signedAttrsImplicit0Base64, 'base64');
    const signedAttrsSetDer = Buffer.from(state.signedAttrsSetDerBase64, 'base64');
    const stateDocDigest = Buffer.from(state.documentDigestBase64, 'base64');
    if (
        !recomputedDocDigest.equals(stateDocDigest) ||
        !recomputedCms.signedAttrsSetDer.equals(signedAttrsSetDer) ||
        !recomputedCms.signedAttrsImplicit0.equals(signedAttrsImplicit0)
    ) {
        throw new PadesError(
            'PreparedSignatureState SignedAttributes or documentDigest do not match preparedPdf',
            { code: 'INVALID_PDF' },
        );
    }

    // TSA RFC 3161 requests use a standard hash algorithm (fall back to sha512 if signing digest is shake256)
    const tsaHashAlgorithm: HashAlgorithmName =
        state.hashAlgorithm === 'shake256' || state.hashAlgorithm === 'sha1'
            ? 'sha512'
            : state.hashAlgorithm;

    const cmsResult = await assemblePadesCms({
        signerCert,
        hashAlgorithm: state.hashAlgorithm,
        signatureAlgorithm: state.signatureAlgorithm,
        pssSaltLength: state.pssSaltLength,
        signedAttrsImplicit0,
        signatureValue: options.signatureValue,
        certificateChain: options.certificateChain,
        signerIdentifier: state.signerIdentifier,
        signaturePolicyStore: options.signaturePolicyStore,
        getSignatureTimestamp:
            needsTsa && tsaClient
                ? async (signatureValue: Buffer) => {
                      const sigDigest = computeCmsDigest(tsaHashAlgorithm, signatureValue);
                      let tokenDer: Buffer;
                      try {
                          tokenDer = await tsaClient.getTimestampToken(sigDigest, tsaHashAlgorithm);
                      } catch (err) {
                          if (err instanceof PadesError) throw err;
                          throw new PadesError(
                              `TSA request failed: ${err instanceof Error ? err.message : String(err)}`,
                              { code: 'TSA_HTTP_ERROR', retryable: true, cause: err },
                          );
                      }
                      const check = verifyTimestampToken(tokenDer, sigDigest, {
                          isPreHashed: true,
                          expectedHashAlgorithm: tsaHashAlgorithm,
                      });
                      if (!check.valid) {
                          throw new PadesError(
                              `TSA returned an invalid signature timestamp token: ${check.error}`,
                              { code: 'INVALID_TIMESTAMP' },
                          );
                      }
                      return tokenDer;
                  }
                : undefined,
    });

    let signedPdf = injectSignatureIntoPreparedPdf(
        {
            buffer: preparedPdf,
            byteRange: state.byteRange,
            contentsHexStart: state.contentsHexStart,
            contentsHexLength: state.contentsHexLength,
            signatureLength: state.signatureLength,
        },
        cmsResult.cmsDer,
    );

    if (level === 'B-LT' || level === 'B-LTA') {
        try {
            signedPdf = await addLtv(signedPdf, {
                revocationProvider: options.revocationProvider,
                extraValidationData: options.extraValidationData,
                strictLtv: options.strictLtv ?? true,
                rejectRevoked: options.rejectRevoked,
            });
        } catch (err) {
            if (err instanceof PadesError) {
                throw new PadesError(err.message, {
                    code: err.code,
                    retryable: err.retryable,
                    cause: err,
                    partialPdf: signedPdf,
                });
            }
            throw new PadesError(
                `Failed to add LTV validation data: ${err instanceof Error ? err.message : String(err)}`,
                { code: 'REVOCATION_HTTP_ERROR', retryable: true, cause: err, partialPdf: signedPdf },
            );
        }
    }

    if (level === 'B-LTA' && tsaClient) {
        try {
            signedPdf = await addDocTimestamp(signedPdf, {
                tsa: tsaClient,
                hashAlgorithm: tsaHashAlgorithm,
                signatureLength: options.docTimestampLength ?? DEFAULT_DOC_TIMESTAMP_LENGTH,
            });
        } catch (err) {
            if (err instanceof PadesError) {
                throw new PadesError(err.message, {
                    code: err.code,
                    retryable: err.retryable,
                    cause: err,
                    partialPdf: signedPdf,
                });
            }
            throw new PadesError(
                `Failed to append DocTimeStamp: ${err instanceof Error ? err.message : String(err)}`,
                { code: 'TSA_HTTP_ERROR', retryable: true, cause: err, partialPdf: signedPdf },
            );
        }
    }

    return signedPdf;
}

/**
 * Signs a PDF buffer according to ETSI EN 319 142-1 (PAdES B-B, B-T, B-LT, B-LTA).
 * Single-call facade built on top of `prepareSignature()` and `finalizeSignature()`.
 */
export async function signPdf(pdf: Buffer, options: SignPdfOptions): Promise<Buffer> {
    const level: PadesLevel = options.level ?? 'B-B';
    const needsTsa =
        level === 'B-T' || level === 'B-LT' || level === 'B-LTA' || Boolean(options.includeContentTimestamp);
    const tsaClient = resolveTsaClient(options.tsa);
    if (needsTsa && !tsaClient) {
        throw new PadesError(
            `PAdES level "${level}"${options.includeContentTimestamp ? ' / includeContentTimestamp' : ''} requires options.tsa (TsaClient or HttpTsaOptions)`,
            { code: 'CONFIGURATION_ERROR' },
        );
    }

    const certificate = await options.signer.getCertificate();
    let prepared = prepareSignature(pdf, {
        certificate,
        hashAlgorithm: options.hashAlgorithm,
        subFilter: options.subFilter,
        signatureAlgorithm: options.signer.signatureAlgorithm,
        pssSaltLength: options.signer.pssSaltLength,
        signerIdentifier: options.signerIdentifier,
        fieldName: options.fieldName,
        reason: options.reason,
        location: options.location,
        contactInfo: options.contactInfo,
        name: options.name,
        signingDate: options.signingDate,
        visible: options.visible,
        docMdpPermission: options.docMdpPermission,
        fieldMdp: options.fieldMdp,
        signaturePolicy: options.signaturePolicy,
        commitmentType: options.commitmentType,
        signerAttributes: options.signerAttributes,
        contentTimestampTokenDer: options.contentTimestampTokenDer,
        pdfA: options.pdfA,
        signatureLength: options.signatureLength,
        reserveTsaSpace: needsTsa,
    });

    // If includeContentTimestamp is requested, obtain an RFC 3161 content-time-stamp over the EXACT
    // prepared ByteRange bytes and rebuild SignedAttributes deterministically (ETSI EN 319 122-1 §5.2.8)
    if (options.includeContentTimestamp && tsaClient && !options.contentTimestampTokenDer) {
        const contentTsaHash: HashAlgorithmName =
            prepared.state.hashAlgorithm === 'shake256' || prepared.state.hashAlgorithm === 'sha1'
                ? 'sha512'
                : prepared.state.hashAlgorithm;
        const signedBytes = extractSignedBytes(prepared.preparedPdf, prepared.state.byteRange);
        const contentDigest = computeCmsDigest(contentTsaHash, signedBytes);
        const contentTsTokenDer = await tsaClient.getTimestampToken(contentDigest, contentTsaHash);
        const tsCheck = verifyTimestampToken(contentTsTokenDer, contentDigest, {
            isPreHashed: true,
            expectedHashAlgorithm: contentTsaHash,
        });
        if (!tsCheck.valid) {
            throw new PadesError(`TSA returned an invalid content-time-stamp token: ${tsCheck.error}`, {
                code: 'INVALID_TIMESTAMP',
            });
        }
        const signerCert = parseCertificate(certificate);
        const documentDigest = Buffer.from(prepared.state.documentDigestBase64, 'base64');
        const cmsPrep = preparePadesSignedAttrs({
            documentDigest,
            hashAlgorithm: prepared.state.hashAlgorithm,
            signerCert,
            signatureAlgorithm: prepared.state.signatureAlgorithm,
            pssSaltLength: prepared.state.pssSaltLength,
            signaturePolicy: options.signaturePolicy,
            commitmentType: options.commitmentType,
            signerAttributes: options.signerAttributes,
            contentTimestampTokenDer: contentTsTokenDer,
        });
        prepared = {
            preparedPdf: prepared.preparedPdf,
            state: {
                ...prepared.state,
                contentTimestampTokenDerBase64: contentTsTokenDer.toString('base64'),
                signedAttrsSetDerBase64: cmsPrep.signedAttrsSetDer.toString('base64'),
                signedAttrsImplicit0Base64: cmsPrep.signedAttrsImplicit0.toString('base64'),
            },
            toBeSigned: {
                ...prepared.toBeSigned,
                signedAttrsDer: cmsPrep.signedAttrsSetDer,
                digest: cmsPrep.digest,
                digestInfoDer: cmsPrep.digestInfoDer,
            },
        };
    }

    const signatureValue = await options.signer.sign(prepared.toBeSigned);
    const certificateChain = options.signer.getCertificateChain
        ? await options.signer.getCertificateChain()
        : undefined;

    return finalizeSignature(prepared.preparedPdf, prepared.state, {
        signatureValue,
        certificateChain,
        level,
        tsa: tsaClient,
        revocationProvider: options.revocationProvider,
        extraValidationData: options.extraValidationData,
        strictLtv: options.strictLtv,
        rejectRevoked: options.rejectRevoked,
        signaturePolicyStore: options.signaturePolicyStore,
        docTimestampLength: options.docTimestampLength,
    });
}

/**
 * Adds or updates Long-Term Validation (/DSS + /VRI) data for all signatures in a PDF
 * according to ETSI EN 319 142-1 §5.4.2 (PAdES B-LT).
 */
export async function addLtv(pdf: Buffer, options: AddLtvOptions = {}): Promise<Buffer> {
    const doc = parsePdfDocument(pdf);
    const signatures = extractExistingSignatures(doc);
    const pdf20 = isPdf20Document(doc);
    const existingDss = extractDssInfo(doc);
    const existingDssStreams = existingDss.dssRef
        ? extractDssStreams(doc, existingDss)
        : { certs: [], ocsps: [], crls: [] };
    const provider = options.revocationProvider ?? new HttpRevocationProvider();

    const allCertsMap = new Map<string, Buffer>();
    const allOcspsMap = new Map<string, Buffer>();
    const allCrlsMap = new Map<string, Buffer>();
    const vriEntries: VriEntryInput[] = [];

    const addUnique = (map: Map<string, Buffer>, buf: Buffer): void => {
        const key = createHash('sha256').update(buf).digest('hex');
        if (!map.has(key)) map.set(key, buf);
    };

    // Determine indices to enforce strictLtv / rejectRevoked on:
    // both the latest non-DocTimeStamp signature AND the latest overall signature (covers extendLta on Sig + DocTS)
    let latestSigIdx = signatures.length - 1;
    let latestNonDocTsIdx = -1;
    for (let i = signatures.length - 1; i >= 0; i--) {
        const s = signatures[i]!;
        if (s.type !== 'DocTimeStamp' && s.subFilter !== 'ETSI.RFC3161') {
            latestNonDocTsIdx = i;
            break;
        }
    }

    for (let sigIdx = 0; sigIdx < signatures.length; sigIdx++) {
        const sig = signatures[sigIdx]!;
        const shouldEnforceStrict = sigIdx === latestSigIdx || sigIdx === latestNonDocTsIdx;
        const sigCertsDer: Buffer[] = [];
        try {
            const cms = parseCmsSignedData(sig.contentsDer);
            for (const c of cms.certificates) {
                sigCertsDer.push(c.rawDer);
            }
            // Also include TSA certificates from signatureTimeStampToken and contentTimestamp (ETSI EN 319 142-1 B-LT)
            for (const tsDer of [
                cms.signerInfo.signatureTimestampTokenDer,
                cms.signerInfo.contentTimestampTokenDer,
            ]) {
                if (!tsDer) continue;
                try {
                    const tsaCms = parseCmsSignedData(tsDer);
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

        // Merge with extra certs and existing /DSS /Certs so issuer lookup succeeds offline and on renewal
        const extraCerts = options.extraValidationData?.certs ?? [];
        const lookupCerts = deduplicateBuffers([...sigCertsDer, ...extraCerts, ...existingDssStreams.certs]);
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

        // Enforce per-certificate LTV completeness & rejectRevoked on the latest signature AND latest DocTimeStamp
        if (shouldEnforceStrict && (options.strictLtv || options.rejectRevoked)) {
            const availableOcsps = deduplicateBuffers([...sigOcsps, ...existingDssStreams.ocsps]);
            const availableCrls = deduplicateBuffers([...sigCrls, ...existingDssStreams.crls]);
            const parsedSigCerts = sigCerts
                .map((der) => {
                    try {
                        return parseCertificate(der);
                    } catch {
                        return undefined;
                    }
                })
                .filter((c): c is ParsedCertificate => c !== undefined);

            // Walk issuer chains from all CMS/TSA certs through parsedSigCerts so AIA-fetched intermediates are also checked
            const targetCertsMap = new Map<string, ParsedCertificate>();
            const seedCerts = deduplicateBuffers([...sigCertsDer])
                .map((der) => {
                    try {
                        return parseCertificate(der);
                    } catch {
                        return undefined;
                    }
                })
                .filter((c): c is ParsedCertificate => c !== undefined);
            for (const seed of seedCerts) {
                let cur: ParsedCertificate | undefined = seed;
                const seenWalk = new Set<string>();
                while (cur && !seenWalk.has(cur.fingerprint256)) {
                    seenWalk.add(cur.fingerprint256);
                    targetCertsMap.set(cur.fingerprint256, cur);
                    if (cur.subjectDer.equals(cur.issuerDer)) break;
                    cur = parsedSigCerts.find(
                        (cand) =>
                            cand.fingerprint256 !== cur!.fingerprint256 &&
                            cur!.x509.checkIssued(cand.x509) &&
                            cur!.x509.verify(cand.x509.publicKey),
                    );
                }
            }
            const targetCerts = [...targetCertsMap.values()];

            const missingRevocation: string[] = [];
            for (const cert of targetCerts) {
                if (cert.subjectDer.equals(cert.issuerDer) || cert.hasOcspNoCheck) continue;
                const issuer = parsedSigCerts.find(
                    (cand) =>
                        cand.fingerprint256 !== cert.fingerprint256 &&
                        cert.x509.checkIssued(cand.x509) &&
                        cert.x509.verify(cand.x509.publicKey),
                );
                if (!issuer) {
                    missingRevocation.push(`${cert.subject} (missing issuer)`);
                    continue;
                }
                let statusFound: 'good' | 'revoked' | undefined;
                for (const ocspDer of availableOcsps) {
                    const r = verifyOcspForCertificate(ocspDer, cert, issuer);
                    if (r?.signatureValid && r.status !== 'unknown') {
                        statusFound = r.status;
                        if (r.status === 'revoked') break;
                    }
                }
                if (statusFound !== 'revoked') {
                    for (const crlDer of availableCrls) {
                        const r = verifyCrlForCertificate(crlDer, cert, issuer);
                        if (r?.signatureValid && r.status !== 'unknown') {
                            statusFound = r.status;
                            if (r.status === 'revoked') break;
                        }
                    }
                }
                if (!statusFound) {
                    missingRevocation.push(cert.subject);
                } else if (statusFound === 'revoked' && options.rejectRevoked) {
                    throw new PadesError(
                        `Certificate "${cert.subject}" is REVOKED according to collected validation data`,
                        { code: 'SIGNER_REVOKED' },
                    );
                }
            }
            if (options.strictLtv && missingRevocation.length > 0) {
                throw new PadesError(
                    `Incomplete PAdES B-LT/B-LTA validation data for signature "${sig.fieldName}": ` +
                        `missing verified OCSP/CRL for [${missingRevocation.join(', ')}]. ` +
                        'Provide a reachable revocationProvider, extraValidationData, or pass strictLtv: false.',
                    { code: 'LTV_INCOMPLETE', retryable: true },
                );
            }
        }

        // VRI key = uppercase SHA-1 of the signature's /Contents byte string (ETSI EN 319 142-1 §5.4.2.2)
        // PDF 1.x includes padding for both signatures and timestamps. Keep native PDF 2.0 timestamp handling.
        const isDocTs = sig.type === 'DocTimeStamp' || sig.subFilter === 'ETSI.RFC3161';
        const vriInput = pdf20 && isDocTs ? sig.contentsDer : Buffer.from(sig.contentsHexRaw, 'hex');
        const vriKey = createHash('sha1').update(vriInput).digest('hex').toUpperCase();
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

    if (options.strictLtv && bundle.ocsps.length === 0 && bundle.crls.length === 0) {
        throw new PadesError(
            'Could not collect any OCSP or CRL revocation data for PAdES B-LT/B-LTA validation data (/DSS). ' +
                'Provide a reachable revocationProvider, extraValidationData, or pass strictLtv: false.',
            { code: 'LTV_INCOMPLETE', retryable: true },
        );
    }

    return appendDssIncrementalUpdate(pdf, bundle, vriEntries);
}

/**
 * Performs a compliant PAdES B-LTA archival renewal (ETSI EN 319 142-1 §5.4.3):
 * 1. Embeds fresh `/DSS` + `/VRI` validation data for all existing signatures AND prior `DocTimeStamp`s.
 * 2. Appends a new RFC 3161 `DocTimeStamp` covering the entire updated document.
 */
export async function extendLta(pdf: Buffer, options: ExtendLtaOptions): Promise<Buffer> {
    const withLtv = await addLtv(pdf, {
        revocationProvider: options.revocationProvider,
        extraValidationData: options.extraValidationData,
        strictLtv: options.strictLtv ?? true,
    });
    try {
        return await addDocTimestamp(withLtv, {
            tsa: options.tsa,
            hashAlgorithm: options.hashAlgorithm,
            signatureLength: options.signatureLength,
        });
    } catch (err) {
        if (err instanceof PadesError) {
            throw new PadesError(err.message, {
                code: err.code,
                retryable: err.retryable,
                cause: err,
                partialPdf: withLtv,
            });
        }
        throw new PadesError(
            `Failed to append archival DocTimeStamp during extendLta: ${err instanceof Error ? err.message : String(err)}`,
            { code: 'TSA_HTTP_ERROR', retryable: true, cause: err, partialPdf: withLtv },
        );
    }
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
        throw new PadesError(`TSA returned an invalid DocTimeStamp token: ${check.error}`, {
            code: 'INVALID_TIMESTAMP',
        });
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
            throw new PadesError(
                `Invalid signature fieldName "${requested}": must be non-empty and must not contain "."`,
                { code: 'CONFIGURATION_ERROR' },
            );
        }
        if (existing.has(requested)) {
            throw new PadesError(`Signature fieldName "${requested}" already exists in the PDF AcroForm`, {
                code: 'CONFIGURATION_ERROR',
            });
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
