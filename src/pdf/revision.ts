import { decodeDer } from '../asn1/der.js';
import {
    extractDictEntry,
    hasDuplicateDictKeys,
    parseDictEntries,
    parseRef,
    parseRefArray,
} from './dict.js';
import {
    extractDssInfo,
    getObjectBody,
    getStreamBytes,
    resolveValue,
    type ExtractedDssInfo,
    type ParsedPdfDocument,
    type XrefEntry,
} from './parser.js';

const ALLOWED_DSS_KEYS = new Set(['Type', 'Certs', 'OCSPs', 'CRLs', 'VRI']);
const ALLOWED_VRI_KEYS = new Set(['Type', 'Cert', 'OCSP', 'CRL', 'TU', 'TS']);
const ALLOWED_CATALOG_DSS_KEYS = new Set(['DSS', 'Extensions']);
const ALLOWED_CATALOG_SIG_KEYS = new Set(['DSS', 'Extensions', 'AcroForm', 'Perms']);

export interface RevisionCheckResult {
    valid: boolean;
    reason?: string;
}

function xrefEntriesEqual(a: XrefEntry | undefined, b: XrefEntry): boolean {
    if (!a) return false;
    if (a.type !== b.type) return false;
    if (a.type === 'free') return true;
    if (a.type === 'offset' && b.type === 'offset') {
        return a.offset === b.offset && a.genNum === b.genNum;
    }
    if (a.type === 'compressed' && b.type === 'compressed') {
        return a.objStmNum === b.objStmNum && a.indexInStm === b.indexInStm;
    }
    return false;
}

function normalizePdfValue(val: string): string {
    return val.replace(/\s+/g, ' ').trim();
}

function dictOnlyChangedKeys(
    oldBody: string,
    newBody: string,
    allowedChangedKeys: Set<string>,
): boolean {
    if (hasDuplicateDictKeys(newBody)) return false;
    const oldEntries = parseDictEntries(oldBody);
    const newEntries = parseDictEntries(newBody);

    for (const [k, oldVal] of oldEntries) {
        if (allowedChangedKeys.has(k)) continue;
        const newVal = newEntries.get(k);
        if (newVal === undefined || normalizePdfValue(oldVal) !== normalizePdfValue(newVal)) {
            return false;
        }
    }
    for (const k of newEntries.keys()) {
        if (allowedChangedKeys.has(k)) continue;
        if (!oldEntries.has(k)) return false;
    }
    return true;
}

function isRefArrayAppendOnly(
    signedDoc: ParsedPdfDocument,
    nextDoc: ParsedPdfDocument,
    oldVal: string | undefined,
    newVal: string | undefined,
): boolean {
    const oldResolved = oldVal ? resolveValue(signedDoc, oldVal) : undefined;
    const newResolved = newVal ? resolveValue(nextDoc, newVal) : undefined;
    const oldRefs = oldResolved ? parseRefArray(oldResolved) : [];
    const newRefs = newResolved ? parseRefArray(newResolved) : [];

    if (newRefs.length < oldRefs.length) return false;
    const newSet = new Set(newRefs.map((r) => `${r.objNum}:${r.genNum}`));
    for (const r of oldRefs) {
        if (!newSet.has(`${r.objNum}:${r.genNum}`)) {
            return false;
        }
    }
    return true;
}

function isValidStrictDict(body: string, allowedKeys: Set<string>): boolean {
    if (hasDuplicateDictKeys(body)) return false;
    const entries = parseDictEntries(body);
    if (entries.size === 0) return false;
    for (const k of entries.keys()) {
        if (!allowedKeys.has(k)) return false;
    }
    return true;
}

function validateDssAppendOnly(
    signedDss: ExtractedDssInfo,
    nextDss: ExtractedDssInfo,
    nextDssBody: string,
): boolean {
    if (!isValidStrictDict(nextDssBody, ALLOWED_DSS_KEYS)) return false;

    const checkSuperset = (oldRefs: Array<{ objNum: number }>, newRefs: Array<{ objNum: number }>): boolean => {
        const nextSet = new Set(newRefs.map((r) => r.objNum));
        return oldRefs.every((r) => nextSet.has(r.objNum));
    };
    if (!checkSuperset(signedDss.certsRefs, nextDss.certsRefs)) return false;
    if (!checkSuperset(signedDss.ocspsRefs, nextDss.ocspsRefs)) return false;
    if (!checkSuperset(signedDss.crlsRefs, nextDss.crlsRefs)) return false;
    return true;
}

function validateAcroFormAppendOnly(
    signedDoc: ParsedPdfDocument,
    nextDoc: ParsedPdfDocument,
    oldAcroBody: string,
    newAcroBody: string,
): boolean {
    if (!dictOnlyChangedKeys(oldAcroBody, newAcroBody, new Set(['Fields', 'SigFlags']))) {
        return false;
    }
    return isRefArrayAppendOnly(
        signedDoc,
        nextDoc,
        extractDictEntry(oldAcroBody, 'Fields'),
        extractDictEntry(newAcroBody, 'Fields'),
    );
}

/**
 * Validates that every object change between `signedDoc` (ending at `brEnd`) and `nextDoc`
 * is strictly permitted by PDF incremental update rules:
 * - mode `'dss-only'`: only /DSS, /VRI, DER validation streams, and Catalog /DSS+/Extensions.
 * - mode `'signature'`: adds a new signature/DocTimeStamp widget, AcroForm /Fields append,
 *   Page /Annots append, appearance/font resources, and/or DSS updates without altering content.
 */
export function validateIncrementalRevision(
    signedDoc: ParsedPdfDocument,
    nextDoc: ParsedPdfDocument,
    brEnd: number,
    mode: 'dss-only' | 'signature',
): RevisionCheckResult {
    const signedDss = extractDssInfo(signedDoc);
    const nextDss = extractDssInfo(nextDoc);

    if (mode === 'dss-only' && !nextDss.dssRef) {
        return { valid: false, reason: 'Trailing update contains no /DSS dictionary' };
    }

    const signedCatalog = getObjectBody(signedDoc, signedDoc.rootRef.objNum);
    const nextCatalog = getObjectBody(nextDoc, nextDoc.rootRef.objNum);
    if (!signedCatalog || !nextCatalog) {
        return { valid: false, reason: 'Could not resolve Catalog across revisions' };
    }

    const signedAcroRef = parseRef(extractDictEntry(signedCatalog, 'AcroForm') ?? '');
    const rewritableSignedDssObjs = new Set<number>();
    if (signedDss.dssRef) rewritableSignedDssObjs.add(signedDss.dssRef.objNum);
    const rewritableSignedVriObjs = new Set<number>();
    if (signedDss.vriDictRaw) {
        for (const r of parseRefArray(signedDss.vriDictRaw)) {
            rewritableSignedVriObjs.add(r.objNum);
        }
    }

    const nextVriObjs = new Set<number>();
    if (nextDss.vriDictRaw) {
        for (const r of parseRefArray(nextDss.vriDictRaw)) {
            nextVriObjs.add(r.objNum);
        }
    }
    const nextDssStreamObjs = new Set<number>();
    for (const r of nextDss.certsRefs) nextDssStreamObjs.add(r.objNum);
    for (const r of nextDss.ocspsRefs) nextDssStreamObjs.add(r.objNum);
    for (const r of nextDss.crlsRefs) nextDssStreamObjs.add(r.objNum);

    let sawDssObject = false;

    for (const [objNum, entry] of nextDoc.xref.entries()) {
        const signedEntry = signedDoc.xref.get(objNum);

        // Unchanged xref entry: identical type, offset/objStm, index, and generation
        if (xrefEntriesEqual(signedEntry, entry)) {
            continue;
        }

        // Any changed entry that is free, compressed, or points backwards into signed bytes (< brEnd) is rejected
        if (entry.type !== 'offset' || entry.offset < brEnd) {
            return {
                valid: false,
                reason: `Object ${objNum} xref entry was redirected or altered outside the incremental update`,
            };
        }

        // Genuine XRef stream object at an actual startxref / /Prev offset in the xref chain
        if (nextDoc.xrefOffsets.has(entry.offset) && nextDoc.xrefStreamObjNums.has(objNum)) {
            continue;
        }

        // Catalog rewrite
        if (objNum === nextDoc.rootRef.objNum) {
            const allowedCatalogKeys =
                mode === 'dss-only' ? ALLOWED_CATALOG_DSS_KEYS : ALLOWED_CATALOG_SIG_KEYS;
            if (!dictOnlyChangedKeys(signedCatalog, nextCatalog, allowedCatalogKeys)) {
                return { valid: false, reason: 'Catalog modified disallowed keys after signing' };
            }
            // If AcroForm is inline in Catalog, verify it is strictly append-only
            if (mode === 'signature' && !signedAcroRef) {
                const oldAcro = extractDictEntry(signedCatalog, 'AcroForm');
                const newAcro = extractDictEntry(nextCatalog, 'AcroForm');
                if (oldAcro && newAcro && oldAcro.startsWith('<<') && newAcro.startsWith('<<')) {
                    if (!validateAcroFormAppendOnly(signedDoc, nextDoc, oldAcro, newAcro)) {
                        return { valid: false, reason: 'Inline AcroForm modified disallowed keys after signing' };
                    }
                }
            }
            continue;
        }

        const existedInSignedRevision = Boolean(signedEntry && signedEntry.type !== 'free');
        if (existedInSignedRevision) {
            const newBody = getObjectBody(nextDoc, objNum);
            if (!newBody) {
                return { valid: false, reason: `Could not read rewritten object ${objNum}` };
            }

            // Rewritten pre-existing /DSS dictionary (must be append-only)
            if (rewritableSignedDssObjs.has(objNum)) {
                if (!validateDssAppendOnly(signedDss, nextDss, newBody)) {
                    return { valid: false, reason: 'Rewritten /DSS dictionary removed existing validation data or added invalid keys' };
                }
                sawDssObject = true;
                continue;
            }

            // Rewritten pre-existing /VRI entry dictionary
            if (rewritableSignedVriObjs.has(objNum)) {
                if (!isValidStrictDict(newBody, ALLOWED_VRI_KEYS)) {
                    return { valid: false, reason: `Rewritten /VRI object ${objNum} contains disallowed keys` };
                }
                sawDssObject = true;
                continue;
            }

            if (mode === 'signature') {
                // Rewritten /AcroForm indirect object (append-only /Fields + /SigFlags)
                if (signedAcroRef && objNum === signedAcroRef.objNum) {
                    const oldAcroBody = getObjectBody(signedDoc, objNum);
                    if (!oldAcroBody || !validateAcroFormAppendOnly(signedDoc, nextDoc, oldAcroBody, newBody)) {
                        return { valid: false, reason: 'AcroForm modified disallowed entries between signatures' };
                    }
                    continue;
                }

                // Rewritten /Page object: ONLY /Annots append is allowed (never /Contents, /Resources, etc.)
                const oldBody = getObjectBody(signedDoc, objNum);
                if (oldBody && extractDictEntry(oldBody, 'Type')?.trim() === '/Page') {
                    if (!dictOnlyChangedKeys(oldBody, newBody, new Set(['Annots']))) {
                        return {
                            valid: false,
                            reason: `Page object ${objNum} modified disallowed keys (e.g. /Contents or /Resources) after signing`,
                        };
                    }
                    if (
                        !isRefArrayAppendOnly(
                            signedDoc,
                            nextDoc,
                            extractDictEntry(oldBody, 'Annots'),
                            extractDictEntry(newBody, 'Annots'),
                        )
                    ) {
                        return {
                            valid: false,
                            reason: `Page object ${objNum} removed existing annotations after signing`,
                        };
                    }
                    continue;
                }
            }

            return {
                valid: false,
                reason: `Pre-existing object ${objNum} was modified after signing`,
            };
        }

        // Newly allocated object: MUST be >= signedDoc.size (prevents resolving dangling refs below /Size)
        if (objNum < signedDoc.size) {
            return {
                valid: false,
                reason: `New object ${objNum} reuses an object number below the signed /Size (${signedDoc.size})`,
            };
        }

        if (mode === 'dss-only') {
            if (nextDss.dssRef && objNum === nextDss.dssRef.objNum) {
                const body = getObjectBody(nextDoc, objNum);
                if (!body || !validateDssAppendOnly(signedDss, nextDss, body)) {
                    return { valid: false, reason: 'New /DSS dictionary contains invalid keys' };
                }
                sawDssObject = true;
                continue;
            }
            if (nextVriObjs.has(objNum)) {
                const body = getObjectBody(nextDoc, objNum);
                if (!body || !isValidStrictDict(body, ALLOWED_VRI_KEYS)) {
                    return { valid: false, reason: `New /VRI object ${objNum} contains invalid keys` };
                }
                sawDssObject = true;
                continue;
            }
            if (nextDssStreamObjs.has(objNum)) {
                const streamBytes = getStreamBytes(nextDoc, objNum);
                if (!streamBytes || streamBytes.length === 0) {
                    return { valid: false, reason: `DSS stream object ${objNum} is empty` };
                }
                try {
                    decodeDer(streamBytes);
                } catch {
                    return { valid: false, reason: `DSS stream object ${objNum} is not valid ASN.1 DER` };
                }
                sawDssObject = true;
                continue;
            }
            return {
                valid: false,
                reason: `Unexpected new object ${objNum} in DSS-only trailing update`,
            };
        }
    }

    if (mode === 'dss-only' && !sawDssObject) {
        return { valid: false, reason: 'Trailing update contained no /DSS objects' };
    }
    return { valid: true };
}
