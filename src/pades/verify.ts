import { createHash } from 'node:crypto';
import { decodeDer, TAG } from '../asn1/der.js';
import { OID } from '../asn1/oids.js';
import { checkNameConstraints, parseCertificate, type ParsedCertificate } from '../asn1/x509.js';
import {
    computeCmsDigest,
    isPublicKeyStrongEnough,
    parseCmsSignedData,
    type ParsedCmsSignedData,
    type ParsedTstInfo,
    checkCmsCrypto,
    verifyEssCertId,
    verifyTimestampToken,
} from '../cms/parser.js';
import {
    isTslServiceGrantedAt,
    parseEtsiTrustedList,
    resolveEidasQualificationWithTsl,
    type ParsedTslService,
} from '../eidas/tsl.js';
import { findDictStart, readBalancedDict } from '../pdf/dict.js';
import { extractSignedBytes } from '../pdf/incremental.js';
import {
    extractDictEntry,
    extractDssInfo,
    extractDssStreams,
    extractExistingSignatures,
    extractVriTimestamp,
    getObjectBody,
    parsePdfDocument,
    parseRef,
    resolveValue,
    type ExtractedDssInfo,
    type ExtractedDssStreams,
    type ExtractedPdfSignature,
    type ParsedPdfDocument,
} from '../pdf/parser.js';
import { validateIncrementalRevision } from '../pdf/revision.js';
import {
    verifyCrlSetForCertificate,
    verifyOcspForCertificate,
    type RevocationCheckResult,
} from '../revocation/verify.js';
import type {
    EidasQualificationLevel,
    EtsiSubIndication,
    EtsiValidationStatus,
    PadesLevel,
    SignatureVerificationDetail,
    TimestampVerificationDetail,
    VerificationResult,
    VerifyPdfOptions,
} from './types.js';

const LEVEL_RANK: Record<PadesLevel, number> = {
    'B-B': 1,
    'B-T': 2,
    'B-LT': 3,
    'B-LTA': 4,
};

interface VerificationContext {
    readonly pdf: Buffer;
    readonly doc: ParsedPdfDocument;
    readonly dss: ExtractedDssInfo;
    readonly dssStreams: ExtractedDssStreams;
    readonly dssParsedCerts: ParsedCertificate[];
    /** Explicit trust anchors supplied via options.trustedCertificates (valid for both CA and TSA) */
    readonly explicitTrustAnchors: ParsedCertificate[];
    /** Parsed ETSI TS 119 612 Trusted List services (role-separated: CA/QC vs TSA/QTST, evaluated at refDate) */
    readonly tslServices: ParsedTslService[];
    readonly options: VerifyPdfOptions;
    readonly now: Date;
}

function getTrustAnchorsForRole(
    ctx: VerificationContext,
    role: 'ca' | 'tsa',
    refDate: Date,
): ParsedCertificate[] {
    const map = new Map<string, ParsedCertificate>();
    for (const c of ctx.explicitTrustAnchors) {
        map.set(c.fingerprint256, c);
    }
    for (const svc of ctx.tslServices) {
        const matchesRole = role === 'ca' ? svc.isQualifiedCa : svc.isQualifiedTsa;
        if (matchesRole && isTslServiceGrantedAt(svc, refDate)) {
            for (const c of svc.certificates) {
                if (!map.has(c.fingerprint256)) {
                    map.set(c.fingerprint256, c);
                }
            }
        }
    }
    return [...map.values()];
}

interface CoveringProofs {
    earliest?: ParsedTstInfo;
    all: ParsedTstInfo[];
}

interface ByteRangeCheckResult {
    byteRangeGapValid: boolean;
    coversWholeDocument: boolean;
    signedBytes: Buffer;
}

/**
 * Verifies all PAdES signatures and RFC 3161 Document Time-Stamps in a PDF document.
 */
export function verifyPdf(pdf: Buffer, options: VerifyPdfOptions = {}): VerificationResult {
    const ctx = buildVerificationContext(pdf, options);
    const extracted = extractExistingSignatures(ctx.doc);

    // Pre-parse each signature's signed revision once for per-revision integrity diffing (C1 + C2)
    const revisionDocs: Array<ParsedPdfDocument | undefined> = extracted.map((sig) => {
        const [o1, l1, o2, l2] = sig.byteRange;
        const brEnd = o2 + l2;
        if (o1 !== 0 || l1 <= 0 || o2 <= l1 || l2 <= 0 || brEnd > pdf.length) return undefined;
        try {
            return parsePdfDocument(pdf.subarray(0, brEnd));
        } catch {
            return undefined;
        }
    });

    // Determine the single authoritative DocMDP certification level ONLY from Catalog /Perms /DocMDP
    // in the certified revision (ISO 32000-1 §12.8.2.2.1), and propagate it + accumulated FieldMDP locks
    let activeDocMdp: 1 | 2 | 3 | undefined;
    if (extracted.length > 0) {
        const firstSig = extracted[0]!;
        const certDoc = revisionDocs[0] ?? ctx.doc;
        const catalogBody = getObjectBody(certDoc, certDoc.rootRef.objNum);
        const permsBody = catalogBody ? resolveValue(certDoc, extractDictEntry(catalogBody, 'Perms')) : undefined;
        const docMdpRef = permsBody ? parseRef(extractDictEntry(permsBody, 'DocMDP') ?? '') : undefined;
        if (docMdpRef && docMdpRef.objNum === firstSig.sigObjNum && firstSig.docMdpPermission) {
            activeDocMdp = firstSig.docMdpPermission;
        }
    }

    // Pre-compute revision coverage and accumulated FieldMDP locks in chronological order
    const accumulatedFieldMdpLocks: Array<{ action: 'All' | 'Include' | 'Exclude'; fields?: string[] }> = [];
    const perSigPre = extracted.map((sig, idx) => {
        const nextSig = idx + 1 < extracted.length ? extracted[idx + 1] : undefined;
        const signedRevDoc = revisionDocs[idx];
        const nextRevDoc = idx + 1 < extracted.length ? revisionDocs[idx + 1] : ctx.doc;
        const errors: string[] = [];
        const warnings: string[] = [];
        const isDocTimestamp = sig.type === 'DocTimeStamp' || sig.subFilter === 'ETSI.RFC3161';

        if (idx > 0 && activeDocMdp === 1 && !isDocTimestamp) {
            errors.push('Signature added after an earlier DocMDP P=1 certification (no changes permitted)');
        }
        if (sig.fieldMdp) {
            accumulatedFieldMdpLocks.push(sig.fieldMdp);
        }

        const coverage = validateByteRangeAndCoverage(
            ctx,
            sig,
            signedRevDoc,
            nextSig,
            nextRevDoc,
            activeDocMdp,
            [...accumulatedFieldMdpLocks],
            errors,
        );
        return { sig, isDocTimestamp, coverage, errors, warnings };
    });

    // Pass 1 (newest -> oldest): validate all DocTimeStamps first so ONLY fully verified & trusted
    // DocTimeStamps provide POE (Proof of Existence) to earlier revisions (ETSI EN 319 102-1 §5.6)
    const details = new Array<SignatureVerificationDetail>(extracted.length);
    const trustedDocTsPoes: Array<{ coveredPrefix: number; info: ParsedTstInfo }> = [];

    const coveringProofs = (sigBrEnd: number): CoveringProofs => {
        const proofs: CoveringProofs = { all: [] };
        for (const poe of trustedDocTsPoes) {
            if (poe.coveredPrefix >= sigBrEnd) {
                proofs.all.push(poe.info);
                proofs.earliest = earliestProof(proofs.earliest, poe.info);
            }
        }
        return proofs;
    };

    for (let idx = extracted.length - 1; idx >= 0; idx--) {
        const item = perSigPre[idx]!;
        if (!item.isDocTimestamp) continue;
        const sigBrEnd = item.sig.byteRange[2] + item.sig.byteRange[3];
        const { detail, info } = verifyDocTimestampSignature(
            ctx,
            item.sig,
            item.coverage,
            coveringProofs(sigBrEnd),
            item.errors,
            item.warnings,
        );
        details[idx] = detail;

        // Untrusted DocTimeStamps MUST NEVER grant POE (even when allowUntrusted is set)
        if (detail.status === 'TOTAL_PASSED' && info) {
            trustedDocTsPoes.push({ coveredPrefix: item.sig.byteRange[1], info });
        }
    }

    // Pass 2: validate all CMS PAdES signatures using only trusted DocTimeStamp POEs
    for (let idx = 0; idx < extracted.length; idx++) {
        const item = perSigPre[idx]!;
        if (item.isDocTimestamp) continue;
        const sigBrEnd = item.sig.byteRange[2] + item.sig.byteRange[3];
        details[idx] = verifyCmsPadesSignature(
            ctx,
            item.sig,
            item.coverage,
            coveringProofs(sigBrEnd),
            item.errors,
            item.warnings,
        );
    }

    const hasDss = Boolean(ctx.dss.dssRef);
    // Determine which DocTimeStamp indices actually cover a revision containing /DSS revocation data
    // (handles both `Sig -> LTV -> DocTS -> LTV` = B-LTA and `Sig -> DocTS -> LTV` = B-LT, plus compressed /ObjStm /DSS)
    const docTsCoversDss = new Set<number>();
    for (let idx = 0; idx < extracted.length; idx++) {
        if (!details[idx]?.isDocTimestamp || !details[idx]?.valid) continue;
        const revDoc = revisionDocs[idx];
        if (!revDoc) continue;
        const revDss = extractDssInfo(revDoc);
        if (revDss.dssRef && (revDss.ocspsRefs.length > 0 || revDss.crlsRefs.length > 0)) {
            docTsCoversDss.add(idx);
        }
    }
    const overallLevel = classifyPadesLevels(details, hasDss, docTsCoversDss);

    const overallStatus: EtsiValidationStatus =
        details.length === 0
            ? 'TOTAL_FAILED'
            : details.every((d) => d.status === 'TOTAL_PASSED')
                ? 'TOTAL_PASSED'
                : details.some((d) => d.status === 'TOTAL_FAILED')
                    ? 'TOTAL_FAILED'
                    : 'INDETERMINATE';

    return {
        valid: details.length > 0 && details.every((d) => d.valid),
        status: overallStatus,
        signatures: details,
        hasDss,
        dssCounts: {
            certs: ctx.dss.certsRefs.length,
            ocsps: ctx.dss.ocspsRefs.length,
            crls: ctx.dss.crlsRefs.length,
            vriEntries: ctx.dss.vriKeys.length,
        },
        validationTime: ctx.options.validationDate ?? ctx.now,
        overallLevel,
    };
}

function buildVerificationContext(pdf: Buffer, options: VerifyPdfOptions): VerificationContext {
    const doc = parsePdfDocument(pdf);
    const dss = extractDssInfo(doc);
    const hasDss = Boolean(dss.dssRef);
    const dssStreams = hasDss ? extractDssStreams(doc, dss) : { certs: [], ocsps: [], crls: [] };
    const dssParsedCerts: ParsedCertificate[] = [];
    for (const der of dssStreams.certs) {
        try {
            dssParsedCerts.push(parseCertificate(der));
        } catch {
            // ignore malformed cert in DSS
        }
    }
    const explicitTrustAnchors = (options.trustedCertificates ?? []).map((c) => parseCertificate(c));

    const tslServices: ParsedTslService[] = [];
    for (const tlInput of options.trustedLists ?? []) {
        const parsedTl =
            typeof tlInput === 'string' || Buffer.isBuffer(tlInput)
                ? parseEtsiTrustedList(tlInput)
                : tlInput;
        for (const svc of parsedTl.services) {
            tslServices.push(svc);
        }
    }

    return {
        pdf,
        doc,
        dss,
        dssStreams,
        dssParsedCerts,
        explicitTrustAnchors,
        tslServices,
        options,
        now: new Date(),
    };
}

function validateByteRangeAndCoverage(
    ctx: VerificationContext,
    sig: ExtractedPdfSignature,
    signedRevDoc: ParsedPdfDocument | undefined,
    nextSig: ExtractedPdfSignature | undefined,
    nextRevDoc: ParsedPdfDocument | undefined,
    activeDocMdp: 1 | 2 | 3 | undefined,
    fieldMdpLocks: Array<{ action: 'All' | 'Include' | 'Exclude'; fields?: string[] }>,
    errors: string[],
): ByteRangeCheckResult {
    const [o1, l1, o2, l2] = sig.byteRange;
    const brEnd = o2 + l2;
    const byteRangeBoundsValid =
        o1 === 0 && l1 > 0 && o2 > l1 && l2 > 0 && brEnd <= ctx.pdf.length;

    let byteRangeGapValid = byteRangeBoundsValid;
    if (byteRangeBoundsValid) {
        if (!sig.contentsSpan) {
            byteRangeGapValid = false;
            errors.push('Could not locate /Contents byte span in signature dictionary');
        } else if (l1 !== sig.contentsSpan[0] || o2 !== sig.contentsSpan[1]) {
            byteRangeGapValid = false;
            errors.push(
                `ByteRange gap [${l1}, ${o2}) does not match /Contents byte span [${sig.contentsSpan[0]}, ${sig.contentsSpan[1]})`,
            );
        }
    }

    const endsAtEofBoundary =
        byteRangeBoundsValid &&
        (brEnd === ctx.pdf.length ||
            ctx.pdf
                .subarray(Math.max(0, brEnd - 16), brEnd)
                .toString('latin1')
                .includes('%%EOF'));

    let postSignatureModificationDetected = false;
    if (byteRangeBoundsValid) {
        if (!nextSig && brEnd < ctx.pdf.length) {
            // Last signature: only whitespace or a strict DSS-only LTV update may follow
            const trailingBytes = ctx.pdf.subarray(brEnd);
            const isWhitespaceOnly = /^\s*$/.test(trailingBytes.toString('latin1'));
            if (!isWhitespaceOnly) {
                if (!signedRevDoc) {
                    postSignatureModificationDetected = true;
                    errors.push('Could not parse signed revision to validate trailing update');
                } else {
                    const check = validateIncrementalRevision(signedRevDoc, ctx.doc, brEnd, 'dss-only');
                    if (!check.valid) {
                        postSignatureModificationDetected = true;
                        errors.push(
                            `Unsigned incremental update or trailing modification detected after the last signature: ${check.reason ?? 'disallowed change'}`,
                        );
                    } else {
                        // Anchor strictly to the end of the final xref section at ctx.doc.lastStartXref
                        // so neither extra bytes nor a duplicated `startxref N %%EOF` tail can be smuggled
                        if (!hasCleanFinalXrefTail(ctx.doc, brEnd)) {
                            postSignatureModificationDetected = true;
                            errors.push('Unreferenced trailing data detected after final xref section');
                        }
                    }
                }
            }
        } else if (nextSig) {
            // Earlier signature followed by another signature / DocTimeStamp: fail closed if either revision failed to parse
            if (!signedRevDoc || !nextRevDoc) {
                postSignatureModificationDetected = true;
                errors.push('Could not parse intermediate PDF revisions to verify post-signature integrity');
            } else {
                const nextIsDocTs = nextSig.type === 'DocTimeStamp' || nextSig.subFilter === 'ETSI.RFC3161';
                if (activeDocMdp === 1 && !nextIsDocTs) {
                    postSignatureModificationDetected = true;
                    errors.push('Subsequent signature added after DocMDP P=1 certification (no changes permitted)');
                } else {
                    const revMode = nextIsDocTs ? 'doc-timestamp' : 'signature';
                    const check = validateIncrementalRevision(signedRevDoc, nextRevDoc, brEnd, revMode, {
                        docMdpPermission: activeDocMdp,
                        fieldMdpLocks,
                        expectedSigObjNum: nextSig.sigObjNum,
                    });
                    if (!check.valid) {
                        postSignatureModificationDetected = true;
                        errors.push(
                            `Document content was modified in a later revision after this signature: ${check.reason ?? 'disallowed change'}`,
                        );
                    }
                }
            }
        }
    }

    if (!byteRangeBoundsValid) {
        errors.push(`Invalid ByteRange [${sig.byteRange.join(', ')}]`);
    } else if (!endsAtEofBoundary) {
        errors.push('ByteRange does not end at a PDF %%EOF boundary');
    }

    return {
        byteRangeGapValid,
        coversWholeDocument: endsAtEofBoundary && !postSignatureModificationDetected,
        signedBytes: byteRangeGapValid ? extractSignedBytes(ctx.pdf, sig.byteRange) : Buffer.alloc(0),
    };
}

function hasCleanFinalXrefTail(doc: ParsedPdfDocument, brEnd: number): boolean {
    const xrefStart = doc.lastStartXref;
    if (xrefStart < brEnd || xrefStart >= doc.pdf.length) return false;

    let xrefSectionEnd = -1;
    if (!doc.usesXrefStream) {
        const trailerIdx = doc.pdf.indexOf(Buffer.from('trailer', 'ascii'), xrefStart);
        if (trailerIdx === -1) return false;
        const afterTrailerPos = trailerIdx + 7;
        const afterTrailerStr = doc.pdf.subarray(afterTrailerPos).toString('latin1');
        const dictStart = findDictStart(afterTrailerStr);
        if (dictStart === -1) return false;
        const dictStr = readBalancedDict(afterTrailerStr, dictStart);
        xrefSectionEnd = afterTrailerPos + dictStart + dictStr.length;
    } else {
        const endStreamIdx = doc.pdf.indexOf(Buffer.from('endstream', 'ascii'), xrefStart);
        const searchFrom = endStreamIdx !== -1 ? endStreamIdx + 9 : xrefStart;
        const endObjIdx = doc.pdf.indexOf(Buffer.from('endobj', 'ascii'), searchFrom);
        if (endObjIdx === -1) return false;
        xrefSectionEnd = endObjIdx + 6;
    }

    const tail = doc.pdf.subarray(xrefSectionEnd).toString('latin1');
    return /^\s*startxref\s+\d+\s+%%EOF\s*$/.test(tail);
}

function checkCertificateTimeWindow(
    certInfo: NonNullable<SignatureVerificationDetail['signerCertificate']>,
    label: string,
    allowExpired: boolean,
    errors: string[],
    warnings: string[],
): boolean {
    const target = allowExpired ? warnings : errors;
    if (certInfo.expiredAtValidationTime) {
        target.push(`${label} certificate was expired at validation time`);
    }
    if (certInfo.notYetValidAtValidationTime) {
        target.push(`${label} certificate was not yet valid at validation time`);
    }
    return allowExpired || (!certInfo.expiredAtValidationTime && !certInfo.notYetValidAtValidationTime);
}

// EN 319 102-1 §5.6: the covering proof dates the token, not the OCSP response.
// Limit recovery to a direct trust path with issuer-signed evidence at the explicit control time.
function historicalTsaOcsp(
    ctx: VerificationContext,
    cert: ParsedCertificate,
    token: ParsedTstInfo | undefined,
    proofs: CoveringProofs,
): RevocationCheckResult | undefined {
    const { validationDate, requireRevocationData, allowExpiredCertificates, allowWeakAlgorithms } = ctx.options;
    if (!validationDate || !requireRevocationData || allowExpiredCertificates || allowWeakAlgorithms ||
        token?.accuracyMicros === undefined || validationDate <= cert.validTo) return undefined;

    const accuracy = token.accuracyMicros;
    if (compareTimes(token, { genTime: cert.validFrom }, -accuracy) < 0) return undefined;
    // The earliest covering timestamp can overlap the token even when a later renewal qualifies.
    const proof = proofs.all.find(candidate => candidate.accuracyMicros !== undefined &&
        compareTimes(token, candidate, accuracy + candidate.accuracyMicros) < 0 &&
        compareTimes(candidate, { genTime: cert.validTo }, candidate.accuracyMicros) < 0);
    if (!proof) return undefined;

    for (const issuer of ctx.explicitTrustAnchors) {
        if (issuer.fingerprint256 === cert.fingerprint256 || issuer.validTo < validationDate ||
            compareTimes(token, { genTime: issuer.validFrom }, -accuracy) < 0 ||
            !verifyCertChain(cert, [], [issuer], proof.genTime)) continue;

        let selected: RevocationCheckResult | undefined;
        for (const ocsp of ctx.dssStreams.ocsps) {
            const rev = verifyOcspForCertificate(ocsp, cert, issuer);
            if (!rev?.signatureValid) continue;
            if (rev.status === 'revoked') return undefined;
            if (rev.status === 'good' && !rev.responderCert && rev.thisUpdate && rev.producedAt && rev.nextUpdate &&
                rev.thisUpdate >= issuer.validFrom && rev.thisUpdate >= cert.validFrom && rev.thisUpdate <= cert.validTo &&
                rev.thisUpdate <= rev.producedAt && rev.producedAt < validationDate && validationDate < rev.nextUpdate) {
                if (!selected?.thisUpdate || rev.thisUpdate > selected.thisUpdate) selected = rev;
            }
        }
        if (selected) {
            const crls = verifyCrlSetForCertificate(ctx.dssStreams.crls, cert, issuer);
            if (crls.some(crl => crl.signatureValid && crl.status === 'revoked')) return undefined;
            return selected;
        }
    }
    return undefined;
}

type ReportEvidence = NonNullable<SignatureVerificationDetail['reportEvidence']>;

function cmsReportEvidence(cms: ParsedCmsSignedData): ReportEvidence {
    const { signedAttrsRawSet, digestAlgorithm, messageDigest } = cms.signerInfo;
    const data = signedAttrsRawSet ?? cms.encapContent;
    return {
        signature: data && digestAlgorithm
            ? { algorithm: digestAlgorithm, value: computeCmsDigest(digestAlgorithm, data).toString('base64') }
            : undefined,
        messageDigest: messageDigest?.toString('base64'),
        certificateRefs: [...cms.signerInfo.essCertIdV2Hashes, ...cms.signerInfo.essCertIdV1Hashes]
            .map(({ hashAlgorithmOid, certHash }) => ({ algorithmOid: hashAlgorithmOid!, value: certHash.toString('base64') })),
        revocations: [],
    };
}

function verifyDocTimestampSignature(
    ctx: VerificationContext,
    sig: ExtractedPdfSignature,
    coverage: ByteRangeCheckResult,
    proofs: CoveringProofs,
    errors: string[],
    warnings: string[],
): { detail: SignatureVerificationDetail; info?: ParsedTstInfo } {
    // ETSI EN 319 142-1 §5.4.3 / ISO 32000-2 §12.8.5: DocTimeStamp MUST NOT contain /M, /Reason, /Location, /ContactInfo, /Name, /Reference
    if (
        sig.signingDate !== undefined ||
        sig.reason !== undefined ||
        sig.location !== undefined ||
        sig.contactInfo !== undefined ||
        sig.name !== undefined ||
        sig.hasReferenceEntry
    ) {
        errors.push(
            'DocTimeStamp dictionary contains forbidden signature entries (/M, /Reason, /Location, /ContactInfo, /Name, or /Reference)',
        );
    }

    const tsRes = coverage.byteRangeGapValid
        ? verifyTimestampToken(sig.contentsDer, coverage.signedBytes, {
              allowWeakAlgorithms: ctx.options.allowWeakAlgorithms,
          })
        : { valid: false, error: 'Invalid ByteRange' };

    const tsDetail: TimestampVerificationDetail = {
        valid: tsRes.valid,
        tokenDigest: createHash('sha256').update(sig.contentsDer).digest('base64'),
        genTime: tsRes.tstInfo?.genTime,
        hashAlgorithm: tsRes.tstInfo?.hashAlgorithm,
        tsaSubject: tsRes.tsaCert?.subject,
        error: tsRes.error,
    };
    if (!tsRes.valid && tsRes.error) {
        errors.push(tsRes.error);
    } else if (tsRes.ekuNotCritical) {
        warnings.push('TSA certificate id-kp-timeStamping ExtendedKeyUsage is not marked critical (RFC 3161 §2.3)');
    }

    let signerCertInfo: SignatureVerificationDetail['signerCertificate'];
    let chainTrusted: boolean | undefined;
    let tsaAllChainRevocationCovered = false;
    let reportEvidence: SignatureVerificationDetail['reportEvidence'];
    let tsaHasStaleRevocation = false;
    let tsaCaRevoked = false;
    let essCertIdValid = false;
    if (tsRes.tsaCert) {
        const subsequentDocTsPoe = proofs.earliest;
        const refDate = ctx.options.validationDate ?? subsequentDocTsPoe?.genTime ?? ctx.now;
        signerCertInfo = buildCertInfo(tsRes.tsaCert, refDate);
        const historicalOcsp = tsRes.valid ? historicalTsaOcsp(ctx, tsRes.tsaCert, tsRes.tstInfo, proofs) : undefined;
        checkCertificateTimeWindow(
            signerCertInfo,
            'TSA',
            Boolean(ctx.options.allowExpiredCertificates || historicalOcsp),
            errors,
            warnings,
        );
        if (tsRes.tstInfo?.genTime) {
            const genTimeInfo = buildCertInfo(tsRes.tsaCert, tsRes.tstInfo.genTime);
            if (genTimeInfo.expiredAtValidationTime || genTimeInfo.notYetValidAtValidationTime) {
                const target = ctx.options.allowExpiredCertificates ? warnings : errors;
                target.push('TSA certificate was not valid at timestamp genTime');
            }
        }
        if (tsRes.tsaCert.hasUnknownCriticalExtension) {
            errors.push('TSA certificate contains an unrecognized critical X.509 extension');
        }
        if (tsRes.tsaCert.keyUsageMalformed) {
            errors.push('TSA certificate contains a malformed KeyUsage extension');
        }
        const cms = parseCmsSignedData(sig.contentsDer);
        reportEvidence = cmsReportEvidence(cms);
        essCertIdValid = verifyEssCertId(cms, { allowWeakAlgorithms: true });
        if (tsRes.tstInfo?.hashAlgorithm) {
            const algorithm = tsRes.tstInfo.hashAlgorithm;
            const digest = tsRes.valid ? tsRes.tstInfo.hashedMessage : computeCmsDigest(algorithm, coverage.signedBytes);
            reportEvidence.document = { algorithm, value: digest.toString('base64') };
        }
        const tsaAnchors = getTrustAnchorsForRole(ctx, 'tsa', refDate);
        const combinedTsaPool = [...cms.certificates, ...ctx.dssParsedCerts, ...tsaAnchors];
        let verifiedTsaChain: ParsedCertificate[] | undefined;
        if (tsaAnchors.length > 0) {
            verifiedTsaChain = verifyCertChain(
                tsRes.tsaCert,
                combinedTsaPool,
                tsaAnchors,
                refDate,
                Boolean(ctx.options.allowExpiredCertificates),
                Boolean(ctx.options.allowWeakAlgorithms),
            );
            chainTrusted = verifiedTsaChain !== undefined;
            if (!chainTrusted) errors.push('TSA certificate chain is not trusted');
        } else if (ctx.options.allowUntrusted) {
            warnings.push('No trustedCertificates provided; TSA certificate chain trust was not verified');
        } else {
            errors.push('No trustedCertificates provided; TSA certificate chain trust cannot be established');
        }

        if (ctx.dssStreams.ocsps.length > 0 || ctx.dssStreams.crls.length > 0) {
            const tsaRev = verifyRevocationAcrossChain(
                tsRes.tsaCert,
                combinedTsaPool,
                refDate,
                ctx.dssStreams,
                Boolean(ctx.options.allowWeakAlgorithms),
                errors,
                warnings,
                verifiedTsaChain,
                'TSA certificate',
                ctx.options.validationDate ? undefined : subsequentDocTsPoe,
                { historicalOcsp },
            );
            tsaAllChainRevocationCovered = tsaRev.allChainCovered;
            reportEvidence.revocations.push(...tsaRev.revocations);
            tsaHasStaleRevocation = tsaRev.hasStaleEvidence;
            tsaCaRevoked = tsaRev.caRevoked;
        }
        if (ctx.options.requireRevocationData && !tsaAllChainRevocationCovered) {
            warnings.push('Incomplete OCSP/CRL revocation data for TSA certificate chain');
        }
        // Only expose eIDAS qualification when trust chain was actually verified
        if (signerCertInfo && chainTrusted !== true) {
            signerCertInfo.eidasQualification = undefined;
        }
    }

    const isValid =
        errors.length === 0 && coverage.byteRangeGapValid && coverage.coversWholeDocument && tsRes.valid;
    const etsi = deriveEtsiStatus({
        valid: isValid,
        invalidSignatureFormat: !tsRes.valid && !tsRes.failedCheck,
        cryptoPolicyRejected: tsRes.failedCheck === 'policy',
        integrityValid: tsRes.failedCheck !== 'digest',
        cryptoValid: tsRes.valid,
        coversWholeDocument: coverage.coversWholeDocument,
        chainTrusted,
        signerCertInfo,
        allChainRevocationCovered: tsaAllChainRevocationCovered,
        hasStaleRevocation: tsaHasStaleRevocation,
        caRevoked: tsaCaRevoked,
        requireRevocationData: Boolean(ctx.options.requireRevocationData),
        errors,
    });

    const detail: SignatureVerificationDetail = {
        fieldName: sig.fieldName,
        subFilter: sig.subFilter,
        isDocTimestamp: true,
        reportEvidence,
        valid: isValid,
        status: etsi.status,
        subIndication: etsi.subIndication,
        bestSignatureTime: etsi.status === 'TOTAL_PASSED' ? tsRes.tstInfo?.genTime : undefined,
        integrityValid: tsRes.valid || tsRes.failedCheck === 'signature' || tsRes.failedCheck === 'policy',
        cryptoValid: tsRes.valid,
        coversWholeDocument: coverage.coversWholeDocument,
        essCertIdValid,
        signerCertificate: signerCertInfo,
        chainTrusted,
        timestamp: tsDetail,
        byteRange: sig.byteRange,
        errors,
        warnings,
    };
    return { detail, info: tsRes.tstInfo };
}

function verifyCmsPadesSignature(
    ctx: VerificationContext,
    sig: ExtractedPdfSignature,
    coverage: ByteRangeCheckResult,
    proofs: CoveringProofs,
    errors: string[],
    warnings: string[],
): SignatureVerificationDetail {
    const docProof = proofs.earliest;
    const subsequentDocTsPoe = docProof?.genTime;
    let integrityValid = false;
    let digestMismatch = false;
    let cryptoValid = false;
    let cryptoPolicyRejected = false;
    let proofBeforeIssuance = false;
    let essCertIdValid = false;
    let signerCertInfo: SignatureVerificationDetail['signerCertificate'];
    let chainTrusted: boolean | undefined;
    let revocationCheck: RevocationCheckResult | undefined;
    let reportEvidence: SignatureVerificationDetail['reportEvidence'];
    let allChainRevocationCovered = false;
    let timestampChainsCovered = true;
    let timestampDetail: TimestampVerificationDetail | undefined;
    let contentTimestampDetail: TimestampVerificationDetail | undefined;
    let trustedContentTime: ParsedTstInfo | undefined;
    let contentProof: TimestampProof | undefined;
    let timestampOrderFailure = false;
    let signaturePolicyOid: string | undefined;
    let commitmentTypeOid: string | undefined;
    let claimedRoles: string[] | undefined;
    let hasCertifiedAttributes: boolean | undefined;
    let hasSignedAssertions: boolean | undefined;
    let hasContentTimestamp: boolean | undefined;
    let hasSignaturePolicyStore: boolean | undefined;
    let bestSignatureTime: Date | undefined;
    let hasStaleRevocation = false;
    let caRevoked = false;

    try {
        const cms = parseCmsSignedData(sig.contentsDer);
        reportEvidence = cmsReportEvidence(cms);
        signaturePolicyOid = cms.signerInfo.signaturePolicyOid;
        commitmentTypeOid = cms.signerInfo.commitmentTypeOid;
        claimedRoles = cms.signerInfo.claimedRoles;
        hasCertifiedAttributes = cms.signerInfo.hasCertifiedAttributes;
        hasSignedAssertions = cms.signerInfo.hasSignedAssertions;
        hasContentTimestamp = Boolean(cms.signerInfo.contentTimestampTokenDer) || undefined;
        hasSignaturePolicyStore = cms.signerInfo.hasSignaturePolicyStore;

        if (cms.encapContentTypeOid !== OID.DATA) {
            errors.push(`Unexpected CMS eContentType "${cms.encapContentTypeOid}" (expected id-data ${OID.DATA})`);
        }

        // ETSI EN 319 142-1 Table 1 strict PAdES-B checks for ETSI.CAdES.detached
        if (sig.subFilter === 'ETSI.CAdES.detached') {
            if (cms.signerInfo.signingTime) {
                errors.push(
                    'CMS signing-time attribute is present (SHALL NOT be used in PAdES per ETSI EN 319 142-1 §6.3)',
                );
            }
            if (cms.hasCrls) {
                errors.push(
                    'CMS SignedData contains crls field (SHALL NOT be used in PAdES per ETSI EN 319 142-1 §6.3; embed CRLs in /DSS)',
                );
            }
            if (cms.signerInfo.forbiddenPadesAttrOids.length > 0) {
                errors.push(
                    `CMS contains forbidden PAdES attributes: ${cms.signerInfo.forbiddenPadesAttrOids.join(', ')}`,
                );
            }
            if (sig.hasCertEntry) {
                errors.push(
                    'PDF signature dictionary contains /Cert entry (SHALL NOT be present for ETSI.CAdES.detached)',
                );
            }
            if (commitmentTypeOid && sig.reason !== undefined) {
                errors.push(
                    'PDF /Reason SHALL NOT be present when CMS commitment-type-indication attribute is used (ETSI EN 319 142-1 Table 1)',
                );
            }
        }

        // 1. Verify ByteRange digest against CMS messageDigest (handling both detached & legacy adbe.pkcs7.sha1 without signedAttrs)
        if (coverage.byteRangeGapValid && cms.signerInfo.digestAlgorithm) {
            if (sig.subFilter === 'adbe.pkcs7.sha1') {
                if (!ctx.options.allowWeakAlgorithms) {
                    errors.push('Weak SHA-1 digest algorithm is rejected by default');
                } else if (!cms.encapContent) {
                    errors.push('adbe.pkcs7.sha1 signature is missing encapsulated SHA-1 digest');
                } else {
                    const brSha1 = computeCmsDigest('sha1', coverage.signedBytes);
                    reportEvidence.document = { algorithm: 'sha1', value: brSha1.toString('base64') };
                    const encapMatches = brSha1.equals(cms.encapContent);
                    const msgDigestMatches = cms.signerInfo.messageDigest
                        ? computeCmsDigest(cms.signerInfo.digestAlgorithm, cms.encapContent).equals(
                              cms.signerInfo.messageDigest,
                          )
                        : true;
                    integrityValid = encapMatches && msgDigestMatches;
                    if (!integrityValid) {
                        digestMismatch = true;
                        errors.push('Document digest mismatch (PDF was modified after signing)');
                    }
                }
            } else if (cms.signerInfo.messageDigest) {
                if (!ctx.options.allowWeakAlgorithms && cms.signerInfo.digestAlgorithm === 'sha1') {
                    errors.push('Weak SHA-1 digest algorithm is rejected by default');
                } else {
                    const actualDigest = computeCmsDigest(
                        cms.signerInfo.digestAlgorithm,
                        coverage.signedBytes,
                    );
                    integrityValid = actualDigest.equals(cms.signerInfo.messageDigest);
                    digestMismatch = !integrityValid;
                    reportEvidence.document = {
                        algorithm: cms.signerInfo.digestAlgorithm, value: actualDigest.toString('base64'),
                    };
                    if (!integrityValid) {
                        errors.push('Document digest mismatch (PDF was modified after signing)');
                    }
                }
            } else {
                errors.push('Missing messageDigest attribute in CMS');
            }
        } else if (coverage.byteRangeGapValid) {
            errors.push('Missing digest algorithm in CMS');
        }

        // 1b. Verify id-aa-ets-contentTimestamp (ETSI EN 319 122-1 §5.2.8 & EN 319 102-1)
        // Validates imprint over ByteRange, TSA cert validity, trust chain, and /DSS revocation
        if (coverage.byteRangeGapValid && cms.signerInfo.contentTimestampTokenDer) {
            const contentTsCheck = verifyEmbeddedSignatureTimestamp(
                ctx,
                cms.signerInfo.contentTimestampTokenDer,
                coverage.signedBytes,
                proofs,
                errors,
                warnings,
                'Content timestamp',
            );
            contentTimestampDetail = contentTsCheck.detail;
            timestampChainsCovered &&= contentTsCheck.revocationCovered;
            contentProof = contentTsCheck.proof;
            if (contentTsCheck.trusted && contentTimestampDetail.valid) {
                trustedContentTime = contentProof?.info;
            }
            if (contentTsCheck.caRevoked) caRevoked = true;
            reportEvidence.revocations.push(...contentTsCheck.revocations);
            if (contentTsCheck.hasStaleEvidence) hasStaleRevocation = true;
        }

        // 1c. Verify id-aa-ets-sigPolicyStore against id-aa-ets-sigPolicyId (ETSI EN 319 122-1 §5.2.9)
        // Fail-closed: unsigned SignaturePolicyStore MUST NOT be injected without a valid SignaturePolicyId
        if (cms.signerInfo.hasSignaturePolicyStore) {
            const store = cms.signerInfo.signaturePolicyStore;
            if (!cms.signerInfo.signaturePolicyOid || !cms.signerInfo.signaturePolicyHash) {
                errors.push(
                    'SignaturePolicyStore unsigned attribute is present without a matching SignaturePolicyId',
                );
            } else if (!store || store.malformed) {
                errors.push('Malformed SignaturePolicyStore unsigned attribute (ETSI EN 319 122-1 §5.2.9)');
            } else if (store.document) {
                const { hashAlg, hashValue } = cms.signerInfo.signaturePolicyHash;
                if (!hashAlg) {
                    errors.push('Unsupported digest algorithm in SignaturePolicyId');
                } else if (hashAlg === 'sha1' && !ctx.options.allowWeakAlgorithms) {
                    errors.push('Weak SHA-1 digest algorithm in SignaturePolicyId is rejected by default');
                } else {
                    const wholeDocMatch = computeCmsDigest(hashAlg, store.document).equals(hashValue);
                    let asn1PolicyInfoMatch = false;
                    if (!wholeDocMatch) {
                        // ETSI TR 102 272 / RFC 5126 §5.8.1: ASN.1 SignaturePolicy hashes signPolicyInfo (2nd element)
                        try {
                            const asn1Policy = decodeDer(store.document);
                            if (
                                asn1Policy.tag === TAG.SEQUENCE &&
                                asn1Policy.end === store.document.length &&
                                asn1Policy.children.length >= 2 &&
                                asn1Policy.children[1]!.tag === TAG.SEQUENCE
                            ) {
                                asn1PolicyInfoMatch = computeCmsDigest(
                                    hashAlg,
                                    asn1Policy.children[1]!.bytes,
                                ).equals(hashValue);
                            }
                        } catch {
                            // Not an ASN.1 SignaturePolicy document
                        }
                    }
                    if (!wholeDocMatch && !asn1PolicyInfoMatch) {
                        errors.push(
                            'SignaturePolicyStore document digest does not match SignaturePolicyId hash',
                        );
                    }
                }
            }
        }

        // 2. Verify cryptographic signature over SignedAttributes
        const cryptoResult = checkCmsCrypto(cms, coverage.signedBytes, {
            allowWeakAlgorithms: ctx.options.allowWeakAlgorithms,
        });
        cryptoValid = cryptoResult === true;
        cryptoPolicyRejected = cryptoResult === 'policy';
        reportEvidence.cryptoChecked = typeof cryptoResult === 'boolean';
        if (cryptoPolicyRejected) {
            errors.push('CMS algorithm or key rejected by policy');
        } else if (cryptoResult === 'format') {
            errors.push('Invalid CMS signature parameters');
        } else if (!cryptoValid) {
            errors.push('Cryptographic signature verification failed');
        }

        // 3. Verify ESSCertIDv2 / ESSCertID
        essCertIdValid = verifyEssCertId(cms, {
            allowWeakAlgorithms: ctx.options.allowWeakAlgorithms,
        });
        if (!essCertIdValid) {
            if (sig.subFilter === 'ETSI.CAdES.detached') {
                errors.push('Missing or mismatched ESSCertIDv2 attribute (mandatory for PAdES)');
            } else {
                warnings.push('Missing or mismatched ESSCertIDv2/ESSCertID attribute');
            }
        }

        // 4. Verify embedded RFC 3161 signature timestamp (PAdES B-T)
        let embeddedProof: ParsedTstInfo | undefined;
        if (cms.signerInfo.signatureTimestampTokenDer) {
            const tsCheck = verifyEmbeddedSignatureTimestamp(
                ctx,
                cms.signerInfo.signatureTimestampTokenDer,
                cms.signerInfo.signatureValue,
                proofs,
                errors,
                warnings,
            );
            timestampDetail = tsCheck.detail;
            timestampChainsCovered &&= tsCheck.revocationCovered;
            if (contentProof && tsCheck.proof && !isStrictlyEarlier(contentProof, tsCheck.proof)) {
                timestampOrderFailure = true;
                errors.push('Content timestamp is not demonstrably earlier than signature timestamp');
            }
            if (tsCheck.trusted) embeddedProof = tsCheck.proof?.info;
            if (tsCheck.caRevoked) caRevoked = true;
            reportEvidence.revocations.push(...tsCheck.revocations);
            if (tsCheck.hasStaleEvidence) hasStaleRevocation = true;
        } else if (ctx.dss.vriDictRaw) {
            // ISO 32000-2 §12.8.4.3 optional /VRI /TS: supplementary only (never invalidates a valid signature or promotes to B-T)
            const vriKeys = [
                createHash('sha1').update(sig.contentsDer).digest('hex').toUpperCase(),
                createHash('sha1').update(Buffer.from(sig.contentsHexRaw, 'hex')).digest('hex').toUpperCase(),
            ];
            const vriTsDer = extractVriTimestamp(ctx.doc, ctx.dss, vriKeys);
            if (vriTsDer) {
                const vriErrors: string[] = [];
                const vriCheck = verifyEmbeddedSignatureTimestamp(
                    ctx,
                    vriTsDer,
                    cms.signerInfo.signatureValue,
                    // A later DSS update may have added this stream after the approval was timestamped.
                    { all: [] },
                    vriErrors,
                    warnings,
                    'VRI timestamp',
                );
                reportEvidence.revocations.push(...vriCheck.revocations);
                for (const ve of vriErrors) {
                    warnings.push(`Optional /VRI /TS ignored: ${ve}`);
                }
            }
        }

        // 4b. ETSI EN 319 102-1 temporal ordering: content-time-stamp MUST NOT be later than signature timestamp or DocTimeStamp POE
        if (contentTimestampDetail?.valid && contentTimestampDetail.genTime) {
            if (
                timestampDetail?.valid &&
                timestampDetail.genTime &&
                contentTimestampDetail.genTime.getTime() > timestampDetail.genTime.getTime()
            ) {
                errors.push(
                    `Content timestamp genTime (${contentTimestampDetail.genTime.toISOString()}) is later than signature timestamp genTime (${timestampDetail.genTime.toISOString()})`,
                );
            }
            if (
                subsequentDocTsPoe &&
                contentTimestampDetail.genTime.getTime() > subsequentDocTsPoe.getTime()
            ) {
                errors.push(
                    `Content timestamp genTime (${contentTimestampDetail.genTime.toISOString()}) is later than subsequent DocTimeStamp genTime (${subsequentDocTsPoe.toISOString()})`,
                );
            }
        }

        // 5. Signer certificate validity, RFC 5280 KeyUsage, trust chain & DSS revocation
        if (cms.signerCertificate) {
            // Compute Best-Signature-Time (POE): earliest of trusted embedded timestamp or subsequent DocTimeStamp
            const bestProof = earliestProof(embeddedProof, docProof);
            bestSignatureTime = bestProof?.genTime;

            const refDate = ctx.options.validationDate ?? bestSignatureTime ?? ctx.now;
            signerCertInfo = buildCertInfo(cms.signerCertificate, refDate);
            checkCertificateTimeWindow(
                signerCertInfo,
                'Signer',
                Boolean(ctx.options.allowExpiredCertificates),
                errors,
                warnings,
            );

            if (cms.signerCertificate.hasUnknownCriticalExtension) {
                errors.push('Signer certificate contains an unrecognized critical X.509 extension');
            }
            if (cms.signerCertificate.keyUsageMalformed) {
                errors.push('Signer certificate contains a malformed KeyUsage extension');
            }
            const ku = cms.signerCertificate.keyUsage;
            if (ku && !ku.digitalSignature && !ku.contentCommitment) {
                errors.push(
                    'Signer certificate KeyUsage permits neither digitalSignature nor contentCommitment/nonRepudiation',
                );
            }

            const caAnchors = getTrustAnchorsForRole(ctx, 'ca', refDate);
            const combinedPool = [...cms.certificates, ...ctx.dssParsedCerts, ...caAnchors];
            let verifiedChain: ParsedCertificate[] | undefined;
            if (caAnchors.length > 0) {
                verifiedChain = verifyCertChain(
                    cms.signerCertificate,
                    combinedPool,
                    caAnchors,
                    refDate,
                    Boolean(ctx.options.allowExpiredCertificates),
                    Boolean(ctx.options.allowWeakAlgorithms),
                );
                chainTrusted = verifiedChain !== undefined;
                if (!chainTrusted) {
                    errors.push('Signer certificate chain is not trusted');
                } else if (bestProof && compareTimes(bestProof, { genTime: cms.signerCertificate.validFrom },
                    bestProof.accuracyMicros ?? 0n) < 0) {
                    proofBeforeIssuance = true;
                    errors.push('Trusted signature proof predates signer certificate issuance');
                }
            } else if (ctx.options.allowUntrusted) {
                warnings.push('No trustedCertificates provided; certificate chain trust was not verified');
            } else {
                errors.push('No trustedCertificates provided; certificate chain trust cannot be established');
            }

            if (ctx.dssStreams.ocsps.length > 0 || ctx.dssStreams.crls.length > 0) {
                const chainRev = verifyRevocationAcrossChain(
                    cms.signerCertificate,
                    combinedPool,
                    refDate,
                    ctx.dssStreams,
                    Boolean(ctx.options.allowWeakAlgorithms),
                    errors,
                    warnings,
                    verifiedChain,
                    'Signer certificate',
                    ctx.options.validationDate ? undefined : bestProof,
                    { earlierSignerProof: ctx.options.validationDate ? bestProof : undefined },
                );
                revocationCheck = chainRev.leafRevocation;
                reportEvidence.revocations.push(...chainRev.revocations);
                allChainRevocationCovered = chainRev.allChainCovered;
                if (chainRev.hasStaleEvidence) hasStaleRevocation = true;
                if (chainRev.caRevoked) caRevoked = true;
            }
            if (ctx.options.requireRevocationData && !allChainRevocationCovered) {
                warnings.push('Incomplete OCSP/CRL revocation data for signer certificate chain');
            }
            // Only expose eIDAS qualification classification when trust chain was actually verified (Opus B2)
            // When ETSI TS 119 612 trustedLists are supplied, cross-check against granted CA/QC service qualifiers at refDate
            if (signerCertInfo) {
                if (chainTrusted !== true) {
                    signerCertInfo.eidasQualification = undefined;
                } else if (ctx.tslServices.length > 0 && verifiedChain) {
                    const topCert = verifiedChain[verifiedChain.length - 1]!;
                    const matchedAnchor = caAnchors.find(
                        (a) =>
                            a.fingerprint256 === topCert.fingerprint256 ||
                            (topCert.x509.checkIssued(a.x509) && topCert.x509.verify(a.x509.publicKey)),
                    );
                    const fullChainForTsl = matchedAnchor ? [...verifiedChain, matchedAnchor] : verifiedChain;
                    signerCertInfo.eidasQualification = resolveEidasQualificationWithTsl(
                        cms.signerCertificate,
                        fullChainForTsl,
                        ctx.tslServices,
                        refDate,
                    );
                }
            }
        } else {
            errors.push('Signer certificate not found in CMS SignedData');
        }
    } catch (err) {
        errors.push(`CMS parsing error: ${err instanceof Error ? err.message : String(err)}`);
    }

    const sigValid =
        errors.length === 0 &&
        coverage.byteRangeGapValid &&
        coverage.coversWholeDocument &&
        integrityValid &&
        cryptoValid;
    // EN 319 102-1 §5.3.4: only the signed content timestamp establishes a lower bound.
    const provenAfterRevocation =
        trustedContentTime !== undefined &&
        revocationCheck?.revocationTime !== undefined &&
        compareTimes(trustedContentTime, {
            genTime: revocationCheck.revocationTime, subMillis: revocationCheck.revocationSubMillis,
        }, -(trustedContentTime.accuracyMicros ?? 0n)) > 0;

    const etsi = deriveEtsiStatus({
        valid: sigValid,
        proofBeforeIssuance,
        digestMismatch,
        cryptoPolicyRejected,
        invalidSignatureFormat: reportEvidence?.cryptoChecked === false && !cryptoPolicyRejected,
        integrityValid,
        cryptoValid,
        coversWholeDocument: coverage.coversWholeDocument,
        chainTrusted,
        signerCertInfo,
        allChainRevocationCovered: allChainRevocationCovered && timestampChainsCovered,
        hasStaleRevocation,
        caRevoked,
        provenAfterRevocation,
        timestampOrderFailure,
        requireRevocationData: Boolean(ctx.options.requireRevocationData),
        errors,
    });

    return {
        fieldName: sig.fieldName,
        subFilter: sig.subFilter,
        isDocTimestamp: false,
        reportEvidence,
        valid: sigValid,
        status: etsi.status,
        subIndication: etsi.subIndication,
        bestSignatureTime,
        integrityValid,
        cryptoValid,
        coversWholeDocument: coverage.coversWholeDocument,
        essCertIdValid,
        signerCertificate: signerCertInfo,
        chainTrusted,
        revocationStatus: revocationCheck?.status,
        revocationSource: revocationCheck?.source,
        docMdpPermission: sig.docMdpPermission,
        fieldMdp: sig.fieldMdp,
        signaturePolicyOid,
        commitmentTypeOid,
        claimedRoles,
        hasCertifiedAttributes,
        hasSignedAssertions,
        hasContentTimestamp,
        hasSignaturePolicyStore,
        reason: sig.reason,
        location: sig.location,
        contactInfo: sig.contactInfo,
        name: sig.name,
        signingDate: sig.signingDate,
        timestamp: timestampDetail,
        contentTimestamp: contentTimestampDetail,
        byteRange: sig.byteRange,
        errors,
        warnings,
    };
}

type PreciseTime = Pick<ParsedTstInfo, 'genTime' | 'subMillis'>;

// Compare a + offset with b, retaining fractional digits beyond Date and RFC 3161 Accuracy.
function compareTimes(a: PreciseTime, b: PreciseTime, offset: bigint): number {
    const micros = (info: PreciseTime) => BigInt(info.genTime.getTime()) * 1000n +
        BigInt((info.subMillis ?? '').padEnd(3, '0').slice(0, 3));
    const delta = micros(a) + offset - micros(b);
    if (delta !== 0n) return delta > 0n ? 1 : -1;
    const tail = (info: PreciseTime) => (info.subMillis ?? '').slice(3).replace(/0+$/, '');
    const left = tail(a);
    const right = tail(b);
    return left === right ? 0 : left > right ? 1 : -1;
}

function earliestProof(a?: ParsedTstInfo, b?: ParsedTstInfo): ParsedTstInfo | undefined {
    if (!a || !b) return a ?? b;
    return compareTimes(a, b, (a.accuracyMicros ?? 0n) - (b.accuracyMicros ?? 0n)) <= 0 ? a : b;
}

interface TimestampProof {
    info: ParsedTstInfo;
    tsaFingerprint: string;
}

function isStrictlyEarlier(first: TimestampProof, second: TimestampProof): boolean {
    const a = first.info;
    const b = second.info;
    const ordered = a.ordering && b.ordering && first.tsaFingerprint === second.tsaFingerprint;
    if (!ordered && (a.accuracyMicros === undefined || b.accuracyMicros === undefined)) return false;
    const margin = ordered ? 0n : a.accuracyMicros! + b.accuracyMicros!;
    return compareTimes(a, b, margin) < 0;
}

function verifyEmbeddedSignatureTimestamp(
    ctx: VerificationContext,
    tokenDer: Buffer,
    expectedData: Buffer,
    proofs: CoveringProofs,
    errors: string[],
    warnings: string[],
    label = 'Signature timestamp',
): {
    detail: TimestampVerificationDetail;
    revocations: ReportEvidence['revocations'];
    proof?: TimestampProof;
    trusted: boolean;
    revocationCovered: boolean;
    caRevoked: boolean;
    hasStaleEvidence: boolean;
} {
    const tsRes = verifyTimestampToken(tokenDer, expectedData, {
        allowWeakAlgorithms: ctx.options.allowWeakAlgorithms,
    });
    let tsValid = tsRes.valid;
    const revocations: ReportEvidence['revocations'] = [];
    let tsError = tsRes.error;
    let trusted = false;
    let tsaRevocationCovered = false;
    let caRevoked = false;
    let hasStaleEvidence = false;

    if (tsValid && tsRes.ekuNotCritical) {
        warnings.push(`${label} TSA id-kp-timeStamping ExtendedKeyUsage is not marked critical (RFC 3161 §2.3)`);
    }
    if (tsValid && tsRes.tsaCert) {
        if (tsRes.tsaCert.hasUnknownCriticalExtension) {
            tsValid = false;
            tsError = `${label} TSA certificate contains an unrecognized critical X.509 extension`;
        } else if (tsRes.tsaCert.keyUsageMalformed) {
            tsValid = false;
            tsError = `${label} TSA certificate contains a malformed KeyUsage extension`;
        }
    }
    if (tsValid && tsRes.tsaCert) {
        const subsequentDocTsPoe = proofs.earliest;
        const tsRefDate = ctx.options.validationDate ?? subsequentDocTsPoe?.genTime ?? ctx.now;
        const tsaInfo = buildCertInfo(tsRes.tsaCert, tsRefDate);
        const historicalOcsp = historicalTsaOcsp(ctx, tsRes.tsaCert, tsRes.tstInfo, proofs);
        const tsaWindowOk = checkCertificateTimeWindow(
            tsaInfo,
            `${label} TSA`,
            Boolean(ctx.options.allowExpiredCertificates || historicalOcsp),
            errors,
            warnings,
        );
        let genTimeWindowOk = true;
        if (tsRes.tstInfo?.genTime) {
            const genInfo = buildCertInfo(tsRes.tsaCert, tsRes.tstInfo.genTime);
            if (genInfo.expiredAtValidationTime || genInfo.notYetValidAtValidationTime) {
                genTimeWindowOk = Boolean(ctx.options.allowExpiredCertificates);
                const target = ctx.options.allowExpiredCertificates ? warnings : errors;
                target.push(`${label} TSA certificate was not valid at timestamp genTime`);
            }
        }
        if (!tsaWindowOk || !genTimeWindowOk) {
            tsValid = false;
            tsError = genTimeWindowOk
                ? `${label} TSA certificate was not valid at validation time`
                : `${label} TSA certificate was not valid at timestamp genTime`;
        }

        const tsaCms = parseCmsSignedData(tokenDer);
        const tsaAnchors = getTrustAnchorsForRole(ctx, 'tsa', tsRefDate);
        const combinedTsaPool = [...tsaCms.certificates, ...ctx.dssParsedCerts, ...tsaAnchors];
        let tsaChain: ParsedCertificate[] | undefined;
        if (tsValid && tsaAnchors.length > 0) {
            tsaChain = verifyCertChain(
                tsRes.tsaCert,
                combinedTsaPool,
                tsaAnchors,
                tsRefDate,
                Boolean(ctx.options.allowExpiredCertificates),
                Boolean(ctx.options.allowWeakAlgorithms),
            );
            if (!tsaChain) {
                tsValid = false;
                tsError = `${label} TSA certificate chain is not trusted`;
            } else {
                trusted = true;
            }
        }
        // Check /DSS revocation for embedded TSA cert even when allowUntrusted is set (Gemini #4)
        if (tsValid && (ctx.dssStreams.ocsps.length > 0 || ctx.dssStreams.crls.length > 0)) {
            const beforeErrCount = errors.length;
            const tsaRev = verifyRevocationAcrossChain(
                tsRes.tsaCert,
                combinedTsaPool,
                tsRefDate,
                ctx.dssStreams,
                Boolean(ctx.options.allowWeakAlgorithms),
                errors,
                warnings,
                tsaChain,
                'TSA certificate',
                ctx.options.validationDate ? undefined : subsequentDocTsPoe,
                { historicalOcsp },
            );
            caRevoked = tsaRev.caRevoked;
            revocations.push(...tsaRev.revocations);
            tsaRevocationCovered = tsaRev.allChainCovered;
            hasStaleEvidence = tsaRev.hasStaleEvidence;
            if (errors.length > beforeErrCount) {
                tsValid = false;
                tsError = `${label} TSA certificate is revoked`;
            }
        }
    }
    if (!tsValid) {
        errors.push(`${label} invalid: ${tsError ?? 'unknown error'}`);
    } else if (ctx.options.requireRevocationData && !tsaRevocationCovered) {
        warnings.push(`${label}: incomplete OCSP/CRL revocation data for TSA certificate chain`);
    }
    return {
        detail: {
            valid: tsValid,
            tokenDigest: createHash('sha256').update(tokenDer).digest('base64'),
            genTime: tsRes.tstInfo?.genTime,
            hashAlgorithm: tsRes.tstInfo?.hashAlgorithm,
            tsaSubject: tsRes.tsaCert?.subject,
            error: tsError,
        },
        proof: tsValid && tsRes.tstInfo && tsRes.tsaCert
            ? { info: tsRes.tstInfo, tsaFingerprint: tsRes.tsaCert.fingerprint256 } : undefined,
        trusted: trusted && (!ctx.options.requireRevocationData || (tsaRevocationCovered && !hasStaleEvidence)),
        revocationCovered: tsaRevocationCovered,
        revocations,
        caRevoked,
        hasStaleEvidence,
    };
}

function verifyRevocationAcrossChain(
    leaf: ParsedCertificate,
    combinedPool: ParsedCertificate[],
    refDate: Date,
    dssStreams: ExtractedDssStreams,
    allowWeakAlgorithms: boolean,
    errors: string[],
    warnings: string[],
    verifiedChain?: ParsedCertificate[],
    leafLabel = 'Signer certificate',
    referenceProof?: ParsedTstInfo,
    { earlierSignerProof, historicalOcsp }: {
        earlierSignerProof?: ParsedTstInfo;
        historicalOcsp?: RevocationCheckResult;
    } = {},
): {
    leafRevocation?: RevocationCheckResult;
    revocations: ReportEvidence['revocations'];
    allChainCovered: boolean;
    hasStaleEvidence: boolean;
    caRevoked: boolean;
} {
    const chainCerts = verifiedChain
        ? verifiedChain.filter((c) => !c.subjectDer.equals(c.issuerDer))
        : collectNonRootChain(leaf, combinedPool);
    let leafRevocation: RevocationCheckResult | undefined;
    const revocations: ReportEvidence['revocations'] = [];
    let allChainCovered = chainCerts.length > 0;
    let hasStaleEvidence = false;
    let caRevoked = false;

    for (let cIdx = 0; cIdx < chainCerts.length; cIdx++) {
        const targetCert = chainCerts[cIdx]!;
        const rev = targetCert === leaf && historicalOcsp ? historicalOcsp : checkCertificateRevocation(
            targetCert,
            combinedPool,
            dssStreams.ocsps,
            dssStreams.crls,
            allowWeakAlgorithms,
        );
        if (cIdx === 0) {
            leafRevocation = rev;
        }
        if (!rev && !targetCert.hasOcspNoCheck) {
            allChainCovered = false;
        }
        // RFC 6960 §3.2(6): OCSP nextUpdate must be strictly later than the reference time.
        if (rev?.nextUpdate && (rev.source === 'ocsp' ? refDate >= rev.nextUpdate : refDate > rev.nextUpdate)) {
            hasStaleEvidence = true;
            warnings.push(
                `Revocation evidence (${rev.source.toUpperCase()}) for "${targetCert.subject}" expired at ${rev.nextUpdate.toISOString()}`,
            );
        }
        if (rev?.status === 'revoked') {
            if (rev.revocationTime) revocations.push({ fingerprint256: targetCert.fingerprint256, time: rev.revocationTime });
            const label = cIdx === 0 ? leafLabel : `Chain certificate (${targetCert.subject})`;
            const isCompromiseReason =
                rev.revocationReason === 'keyCompromise' ||
                rev.revocationReason === 'cACompromise' ||
                rev.revocationReason === 'aACompromise';
            // EN 319 102-1 §5.5.4 step 4(a) covers both REVOKED_NO_POE and REVOKED_CA_NO_POE.
            // A path valid at the explicit validation date need not have existed at proof time.
            const needsRecovery = rev.revocationTime && compareTimes({
                genTime: rev.revocationTime, subMillis: rev.revocationSubMillis,
            }, { genTime: refDate }, 0n) <= 0;
            const uncertainty = earlierSignerProof?.accuracyMicros ?? 0n;
            const proof = needsRecovery && verifiedChain && earlierSignerProof &&
                compareTimes(earlierSignerProof, { genTime: refDate }, uncertainty) < 0 &&
                (cIdx === 0 || verifiedChain.every(cert =>
                    compareTimes(earlierSignerProof, { genTime: cert.validFrom }, -uncertainty) >= 0 &&
                    compareTimes(earlierSignerProof, { genTime: cert.validTo }, uncertainty) < 0))
                ? earlierSignerProof : referenceProof;
            const margin = proof?.accuracyMicros ?? 0n;
            const cutoff = proof?.genTime ?? refDate;
            // EN 319 102-1 §5.5.4 step 4(a) requires proof before expiration for recovery.
            const revokedAfterSigning = rev.revocationTime !== undefined &&
                (!proof || (cutoff >= targetCert.validFrom && compareTimes(proof, { genTime: targetCert.validTo }, margin) < 0)) &&
                compareTimes(proof ?? { genTime: refDate }, {
                    genTime: rev.revocationTime, subMillis: rev.revocationSubMillis,
                }, margin) < 0;
            // ETSI EN 319 102-1 §5.2.6.1: key/CA compromise invalidates even if revoked after signing
            if (revokedAfterSigning && !isCompromiseReason) {
                warnings.push(
                    `${label} was revoked AFTER ${cutoff === refDate ? 'validation time' : 'signature proof'} (${rev.revocationTime!.toISOString()} > ${cutoff.toISOString()}) via ${rev.source.toUpperCase()}`,
                );
            } else {
                if (cIdx > 0 || leafLabel === 'TSA certificate') {
                    caRevoked = true;
                }
                errors.push(
                    `${label} is REVOKED (via ${rev.source.toUpperCase()}` +
                        (rev.revocationTime ? ` at ${rev.revocationTime.toISOString()}` : '') +
                        (rev.revocationReason ? `, reason=${rev.revocationReason}` : '') +
                        ')',
                );
            }
        }
    }
    return { leafRevocation, revocations, allChainCovered, hasStaleEvidence, caRevoked };
}

function classifyPadesLevels(
    details: SignatureVerificationDetail[],
    hasDss: boolean,
    docTsCoversDss: Set<number>,
): PadesLevel | undefined {
    const hasValidDocTimestampAfter = (sigIndex: number, requireDssCoverage: boolean): boolean => {
        const sigEnd = details[sigIndex]!.byteRange[2] + details[sigIndex]!.byteRange[3];
        return details.some(
            (d, idx) =>
                idx > sigIndex &&
                d.isDocTimestamp &&
                d.valid &&
                d.byteRange[2] + d.byteRange[3] > sigEnd &&
                (!requireDssCoverage || docTsCoversDss.has(idx)),
        );
    };

    let overallLevel: PadesLevel | undefined;
    let allBaseline = true;
    for (let i = 0; i < details.length; i++) {
        const d = details[i]!;
        if (d.isDocTimestamp) continue;
        if (d.subFilter !== 'ETSI.CAdES.detached') {
            allBaseline = false;
            continue;
        }

        const hasValidTimestamp = Boolean(d.timestamp?.valid) || hasValidDocTimestampAfter(i, false);
        // PAdES B-LT requires cryptographically verified revocation status for this signature's chain
        const hasLtv =
            hasDss && (d.revocationStatus === 'good' || d.revocationStatus === 'revoked');
        // PAdES B-LTA requires a valid DocTimeStamp covering BOTH the signature AND a /DSS with revocation data
        const hasLta = hasLtv && hasValidDocTimestampAfter(i, true);

        let level: PadesLevel = 'B-B';
        if (hasValidTimestamp) level = 'B-T';
        if (hasValidTimestamp && hasLtv) level = 'B-LT';
        if (hasValidTimestamp && hasLta) level = 'B-LTA';
        d.detectedLevel = level;

        if (!overallLevel || LEVEL_RANK[level] < LEVEL_RANK[overallLevel]) {
            overallLevel = level;
        }
    }
    return allBaseline ? overallLevel : undefined;
}

function collectNonRootChain(
    leaf: ParsedCertificate,
    pool: ParsedCertificate[],
): ParsedCertificate[] {
    const chain: ParsedCertificate[] = [];
    const visited = new Set<string>();
    let current: ParsedCertificate | undefined = leaf;
    while (current && !visited.has(current.fingerprint256)) {
        visited.add(current.fingerprint256);
        if (current.subjectDer.equals(current.issuerDer)) {
            break; // Stop at self-signed root
        }
        chain.push(current);
        current = pool.find(
            (c) =>
                c.fingerprint256 !== current!.fingerprint256 &&
                !visited.has(c.fingerprint256) &&
                current!.x509.checkIssued(c.x509) &&
                current!.x509.verify(c.x509.publicKey),
        );
    }
    return chain;
}

function classifyEidasQualification(cert: ParsedCertificate): EidasQualificationLevel {
    const qc = cert.qcStatements;
    if (!qc || !qc.isQualified) return 'AdES';
    if (qc.isQscd) {
        if (qc.qcTypes.includes('eseal') && !qc.qcTypes.includes('esign')) {
            return 'QSeal';
        }
        if (qc.qcTypes.length === 0 || qc.qcTypes.includes('esign')) {
            return 'QES';
        }
        // QWAC (web-only) is not a QES/QSeal signing certificate
        return 'AdES-QC';
    }
    return 'AdES-QC';
}

function deriveEtsiStatus(input: {
    valid: boolean;
    proofBeforeIssuance?: boolean;
    invalidSignatureFormat?: boolean;
    digestMismatch?: boolean;
    cryptoPolicyRejected?: boolean;
    integrityValid: boolean;
    cryptoValid: boolean;
    coversWholeDocument: boolean;
    chainTrusted?: boolean;
    signerCertInfo?: SignatureVerificationDetail['signerCertificate'];
    allChainRevocationCovered?: boolean;
    hasStaleRevocation?: boolean;
    caRevoked?: boolean;
    provenAfterRevocation?: boolean;
    timestampOrderFailure?: boolean;
    requireRevocationData?: boolean;
    errors: string[];
}): { status: EtsiValidationStatus; subIndication?: EtsiSubIndication } {
    if (input.valid) {
        // Untrusted (allowUntrusted: true) MUST never claim TOTAL_PASSED per ETSI EN 319 102-1
        if (input.chainTrusted !== true) {
            return { status: 'INDETERMINATE', subIndication: 'NO_CERTIFICATE_CHAIN_FOUND' };
        }
        if (input.requireRevocationData) {
            if (!input.allChainRevocationCovered) {
                return { status: 'INDETERMINATE', subIndication: 'TRY_LATER' };
            }
            if (input.hasStaleRevocation) {
                return { status: 'INDETERMINATE', subIndication: 'REVOCATION_OUT_OF_BOUNDS_NO_POE' };
            }
        }
        return { status: 'TOTAL_PASSED' };
    }
    // 1. Format / structural / post-signature modification failures (checked BEFORE integrity/crypto fallback)
    if (
        !input.coversWholeDocument ||
        input.errors.some(
            (e) =>
                e.includes('CMS parsing error') ||
                e.includes('ByteRange') ||
                e.includes('SHALL NOT') ||
                e.includes('forbidden') ||
                e.includes('DocMDP') ||
                e.includes('FieldMDP') ||
                e.includes('modified in a later revision') ||
                e.includes('Unsigned incremental update'),
        )
    ) {
        return { status: 'TOTAL_FAILED', subIndication: 'FORMAT_FAILURE' };
    }
    // A completed digest comparison is conclusive even when policy later blocks signature verification.
    if (input.digestMismatch && !input.invalidSignatureFormat) {
        return { status: 'TOTAL_FAILED', subIndication: 'HASH_FAILURE' };
    }
    // 2. Cryptographic algorithm constraints (weak hash/key)
    if (input.cryptoPolicyRejected || input.errors.some((e) => e.includes('Weak SHA-1') || e.includes('weak SHA-1'))) {
        return { status: 'INDETERMINATE', subIndication: 'CRYPTO_CONSTRAINTS_FAILURE' };
    }
    // 3. Digest / cryptographic signature verification failures
    if (input.invalidSignatureFormat) {
        return { status: 'TOTAL_FAILED', subIndication: 'FORMAT_FAILURE' };
    }
    if (!input.integrityValid) {
        return { status: 'TOTAL_FAILED', subIndication: 'HASH_FAILURE' };
    }
    if (!input.cryptoValid) {
        return { status: 'TOTAL_FAILED', subIndication: 'SIG_CRYPTO_FAILURE' };
    }
    if (input.proofBeforeIssuance) {
        return { status: 'TOTAL_FAILED', subIndication: 'NOT_YET_VALID' };
    }
    // 4. Revocation (ETSI EN 319 102-1 Table 5: REVOKED vs REVOKED_NO_POE vs REVOKED_CA_NO_POE)
    if (input.errors.some((e) => e.includes('is REVOKED'))) {
        if (input.caRevoked) {
            return { status: 'INDETERMINATE', subIndication: 'REVOKED_CA_NO_POE' };
        }
        if (!input.provenAfterRevocation) {
            return { status: 'INDETERMINATE', subIndication: 'REVOKED_NO_POE' };
        }
        return { status: 'TOTAL_FAILED', subIndication: 'REVOKED' };
    }
    if (input.timestampOrderFailure) {
        return { status: 'INDETERMINATE', subIndication: 'TIMESTAMP_ORDER_FAILURE' };
    }
    // 5. Trust chain
    if (input.chainTrusted === false || input.errors.some((e) => e.includes('No trustedCertificates'))) {
        return { status: 'INDETERMINATE', subIndication: 'NO_CERTIFICATE_CHAIN_FOUND' };
    }
    // 6. Validity window
    if (
        input.signerCertInfo?.expiredAtValidationTime ||
        input.signerCertInfo?.notYetValidAtValidationTime
    ) {
        return { status: 'INDETERMINATE', subIndication: 'OUT_OF_BOUNDS_NO_POE' };
    }
    return { status: 'INDETERMINATE', subIndication: 'GENERIC' };
}

function buildCertInfo(
    cert: ParsedCertificate,
    refDate: Date,
): NonNullable<SignatureVerificationDetail['signerCertificate']> {
    return {
        subject: cert.subject,
        issuer: cert.issuer,
        serialNumber: cert.serialNumberHex,
        validFrom: cert.validFrom,
        validTo: cert.validTo,
        fingerprint256: cert.fingerprint256,
        expiredAtValidationTime: refDate.getTime() > cert.validTo.getTime(),
        notYetValidAtValidationTime: refDate.getTime() < cert.validFrom.getTime(),
        qcStatements: cert.qcStatements,
        eidasQualification: classifyEidasQualification(cert),
    };
}

/**
 * Checks whether a certificate is revoked using all cryptographically verified OCSP responses
 * and CRLs from the PDF /DSS dictionary, selecting the freshest evidence (preferring revoked on tie).
 */
function checkCertificateRevocation(
    cert: ParsedCertificate,
    certPool: ParsedCertificate[],
    ocsps: Buffer[],
    crls: Buffer[],
    allowWeakAlgorithms = false,
    visitedResponders = new Set<string>(),
): RevocationCheckResult | undefined {
    const issuer = certPool.find(
        (c) =>
            c.fingerprint256 !== cert.fingerprint256 &&
            cert.x509.checkIssued(c.x509) &&
            cert.x509.verify(c.x509.publicKey),
    );
    if (!issuer) return undefined;

    const candidates: RevocationCheckResult[] = [];
    for (const ocspDer of ocsps) {
        const res = verifyOcspForCertificate(ocspDer, cert, issuer, { allowWeakAlgorithms });
        if (res && res.signatureValid && res.status !== 'unknown') {
            if (res.responderCert) {
                const respFp = res.responderCert.fingerprint256;
                // RFC 6960 §4.2.2.2.1: a delegated OCSP responder MUST NOT vouch for itself or form a cycle
                if (respFp === cert.fingerprint256 || visitedResponders.has(respFp)) {
                    continue;
                }
                // If delegated responder lacks id-pkix-ocsp-nocheck, recursively verify it with a per-branch visited set
                if (!res.responderCert.hasOcspNoCheck) {
                    const branchVisited = new Set(visitedResponders);
                    branchVisited.add(cert.fingerprint256);
                    branchVisited.add(respFp);
                    const responderRev = checkCertificateRevocation(
                        res.responderCert,
                        certPool,
                        ocsps,
                        crls,
                        allowWeakAlgorithms,
                        branchVisited,
                    );
                    if (responderRev?.status === 'revoked') {
                        continue; // Reject OCSP response signed by a revoked delegated responder
                    }
                }
            }
            candidates.push(res);
        }
    }
    for (const res of verifyCrlSetForCertificate(crls, cert, issuer, { allowWeakAlgorithms })) {
        if (res.signatureValid && res.status !== 'unknown') {
            candidates.push(res);
        }
    }

    if (candidates.length === 0) return undefined;

    candidates.sort((a, b) => {
        const timeA = a.thisUpdate?.getTime() ?? 0;
        const timeB = b.thisUpdate?.getTime() ?? 0;
        if (timeB !== timeA) return timeB - timeA;
        // Prefer 'revoked' over 'good' on equal thisUpdate, then OCSP over CRL
        if (a.status !== b.status) return a.status === 'revoked' ? -1 : 1;
        if (a.source !== b.source) return a.source === 'ocsp' ? -1 : 1;
        return 0;
    });

    return candidates[0];
}

/**
 * Builds and verifies a certificate path from `leaf` up to any certificate in `trustAnchors`
 * using bounded DFS with backtracking (handles cross-certificates and multi-path PKIs),
 * enforcing RFC 5280 BasicConstraints, CA KeyUsage (keyCertSign), unknown critical extensions,
 * key strength, and intermediate CA validity windows at `refDate`.
 * Returns the verified chain `[leaf, ...intermediates]` or `undefined` if untrusted.
 */
function verifyCertChain(
    leaf: ParsedCertificate,
    embedded: ParsedCertificate[],
    trustAnchors: ParsedCertificate[],
    refDate?: Date,
    allowExpired = false,
    allowWeakAlgorithms = false,
): ParsedCertificate[] | undefined {
    const anchorMap = new Map(trustAnchors.map((a) => [a.fingerprint256, a]));
    const pool = [...embedded, ...trustAnchors];
    const MAX_CHAIN_DEPTH = 10;
    const MAX_DFS_STEPS = 256;
    let steps = 0;
    // Memoize failed (fingerprint, intermediatesBelow) pairs to prevent factorial DoS on cross-signed CA meshes (N2)
    const failedStates = new Set<string>();

    const WEAK_CERT_SIG_OIDS = new Set<string>([
        OID.MD2_WITH_RSA,
        OID.MD5_WITH_RSA,
        OID.SHA1_WITH_RSA,
        OID.DSA_WITH_SHA1,
        OID.ECDSA_WITH_SHA1,
    ]);
    const isCertSigAlgStrong = (cert: ParsedCertificate): boolean => {
        if (allowWeakAlgorithms) return true;
        return !WEAK_CERT_SIG_OIDS.has(cert.signatureAlgorithmOid);
    };

    const isTimeValid = (cert: ParsedCertificate): boolean => {
        if (!refDate || allowExpired) return true;
        const t = refDate.getTime();
        return t >= cert.validFrom.getTime() && t <= cert.validTo.getTime();
    };

    const isValidCaIssuer = (
        ca: ParsedCertificate,
        intermediatesBelow: number,
        isAnchor: boolean,
    ): boolean => {
        if (ca.hasUnknownCriticalExtension) return false;
        if (ca.keyUsageMalformed) return false;
        // X.509 v1 trust anchors may omit BasicConstraints (RFC 5280 §6.1)
        if (!ca.isCa && !(isAnchor && !ca.hasBasicConstraints)) return false;
        if (ca.keyUsage && !ca.keyUsage.keyCertSign) return false;
        if (ca.pathLenConstraint !== undefined && intermediatesBelow > ca.pathLenConstraint) {
            return false;
        }
        if (!allowWeakAlgorithms && !isPublicKeyStrongEnough(ca)) return false;
        if (!isAnchor && !isCertSigAlgStrong(ca)) return false;
        if (!isAnchor && !isTimeValid(ca)) return false;
        return true;
    };

    if (!isCertSigAlgStrong(leaf)) {
        return undefined;
    }

    const pathSatisfiesNameConstraints = (
        path: ParsedCertificate[],
        anchor?: ParsedCertificate,
    ): boolean => {
        const fullChain =
            anchor && path[path.length - 1]?.fingerprint256 !== anchor.fingerprint256
                ? [...path, anchor]
                : path;
        for (let caIdx = 1; caIdx < fullChain.length; caIdx++) {
            const ca = fullChain[caIdx]!;
            if (!ca.nameConstraints) continue;
            for (let subIdx = 0; subIdx < caIdx; subIdx++) {
                const sub = fullChain[subIdx]!;
                // RFC 5280 §6.1.3(b): self-issued intermediate certs are exempt (except end-entity leaf at subIdx === 0)
                if (subIdx > 0 && sub.subjectDer.equals(sub.issuerDer)) continue;
                if (!checkNameConstraints(sub, ca.nameConstraints)) {
                    return false;
                }
            }
        }
        return true;
    };

    const dfs = (
        current: ParsedCertificate,
        intermediatesBelow: number,
        visited: Set<string>,
        path: ParsedCertificate[],
    ): ParsedCertificate[] | undefined => {
        if (intermediatesBelow > MAX_CHAIN_DEPTH || ++steps > MAX_DFS_STEPS) return undefined;

        const stateKey = `${current.fingerprint256}:${intermediatesBelow}`;
        if (failedStates.has(stateKey)) return undefined;

        if (anchorMap.has(current.fingerprint256)) {
            return pathSatisfiesNameConstraints(path) ? path : undefined;
        }

        // 1. Check direct issuance by any trust anchor
        let ncRejected = false;
        for (const anchor of trustAnchors) {
            if (
                current.x509.checkIssued(anchor.x509) &&
                current.x509.verify(anchor.x509.publicKey) &&
                isValidCaIssuer(anchor, intermediatesBelow, true)
            ) {
                if (pathSatisfiesNameConstraints(path, anchor)) {
                    return path;
                }
                ncRejected = true;
            }
        }

        // 2. Try every matching intermediate CA with bounded backtracking (handles cross-certs safely)
        for (const candidate of pool) {
            if (steps > MAX_DFS_STEPS) break;
            if (
                candidate.fingerprint256 === current.fingerprint256 ||
                visited.has(candidate.fingerprint256)
            ) {
                continue;
            }
            if (
                isValidCaIssuer(candidate, intermediatesBelow, false) &&
                current.x509.checkIssued(candidate.x509) &&
                current.x509.verify(candidate.x509.publicKey)
            ) {
                visited.add(candidate.fingerprint256);
                const result = dfs(candidate, intermediatesBelow + 1, visited, [...path, candidate]);
                if (result) return result;
                visited.delete(candidate.fingerprint256);
            }
        }

        if (!ncRejected) {
            failedStates.add(stateKey);
        }
        return undefined;
    };

    return dfs(leaf, 0, new Set([leaf.fingerprint256]), [leaf]);
}
