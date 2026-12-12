import { decodeDer } from '../asn1/der.js';
import {
    decodePdfName,
    extractDictEntry,
    hasDuplicateDictKeys,
    parseDictEntries,
    parseNumberArray,
    parseRef,
    parseRefArray,
} from './dict.js';
import { decodePdfString } from './encoding.js';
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
const ALLOWED_CATALOG_DOC_TS_KEYS = new Set(['DSS', 'Extensions', 'AcroForm']);
const ALLOWED_CATALOG_SIG_KEYS = new Set(['DSS', 'Extensions', 'AcroForm', 'Perms']);
// Only value/appearance keys are permitted when filling a pre-existing empty /FT /Sig field (never Rect, P, F)
const ALLOWED_EMPTY_SIG_FILL_KEYS = new Set(['V', 'AP', 'AS', 'Lock', 'SV', 'MK']);
// Never allow mutating /Ff (could clear ReadOnly bit) or /DV on form fields
const ALLOWED_FORM_FIELD_FILL_KEYS = new Set(['V', 'AP', 'AS']);
const FILLABLE_FORM_FIELD_TYPES = new Set(['/Tx', '/Btn', '/Ch']);

export type RevisionValidationMode = 'dss-only' | 'signature' | 'doc-timestamp';

export interface RevisionCheckResult {
    valid: boolean;
    reason?: string;
}

export interface RevisionValidationOptions {
    /** Active DocMDP permission level (1, 2, or 3) from the Catalog /Perms /DocMDP certifying signature */
    docMdpPermission?: 1 | 2 | 3;
    /** Accumulated FieldMDP locking policies from earlier signatures */
    fieldMdpLocks?: Array<{ action: 'All' | 'Include' | 'Exclude'; fields?: string[] }>;
    /** Exact object number of the signature dictionary introduced in `nextDoc` (binds widget /V against overlays) */
    expectedSigObjNum?: number;
}

function resolveFullyQualifiedFieldName(doc: ParsedPdfDocument, objNum: number, fieldBody: string): string {
    const parts: string[] = [];
    const visited = new Set<number>([objNum]);
    let currentBody: string | undefined = fieldBody;

    while (currentBody) {
        const tRaw = extractDictEntry(currentBody, 'T');
        if (tRaw) {
            const localName = decodePdfString(tRaw);
            if (localName) parts.unshift(localName);
        }
        const parentRef = parseRef(extractDictEntry(currentBody, 'Parent') ?? '');
        if (!parentRef || visited.has(parentRef.objNum)) break;
        visited.add(parentRef.objNum);
        currentBody = getObjectBody(doc, parentRef.objNum);
    }
    return parts.join('.');
}

function resolveInheritedFieldFlags(doc: ParsedPdfDocument, objNum: number, fieldBody: string): number {
    const visited = new Set<number>([objNum]);
    let currentBody: string | undefined = fieldBody;
    while (currentBody) {
        const ffRaw = resolveValue(doc, extractDictEntry(currentBody, 'Ff'));
        if (ffRaw !== undefined) {
            const parsed = parseInt(ffRaw.trim(), 10);
            if (!Number.isNaN(parsed)) return parsed;
        }
        const parentRef = parseRef(extractDictEntry(currentBody, 'Parent') ?? '');
        if (!parentRef || visited.has(parentRef.objNum)) break;
        visited.add(parentRef.objNum);
        currentBody = getObjectBody(doc, parentRef.objNum);
    }
    return 0;
}

function resolveInheritedFieldType(doc: ParsedPdfDocument, objNum: number, fieldBody: string): string {
    const visited = new Set<number>([objNum]);
    let currentBody: string | undefined = fieldBody;
    while (currentBody) {
        const ftRaw = extractDictEntry(currentBody, 'FT');
        if (ftRaw) return decodePdfName(ftRaw.trim());
        const parentRef = parseRef(extractDictEntry(currentBody, 'Parent') ?? '');
        if (!parentRef || visited.has(parentRef.objNum)) break;
        visited.add(parentRef.objNum);
        currentBody = getObjectBody(doc, parentRef.objNum);
    }
    return '';
}

function fieldNameMatchesLockEntry(fieldName: string, lockTarget: string): boolean {
    return fieldName === lockTarget || fieldName.startsWith(`${lockTarget}.`);
}

function isFieldLockedByFieldMdp(
    fieldName: string,
    locks: Array<{ action: 'All' | 'Include' | 'Exclude'; fields?: string[] }> | undefined,
): boolean {
    if (!locks || locks.length === 0) return false;
    for (const lock of locks) {
        if (lock.action === 'All') return true;
        const listed = (lock.fields ?? []).some((target) => fieldNameMatchesLockEntry(fieldName, target));
        if (lock.action === 'Include' && listed) return true;
        if (lock.action === 'Exclude' && !listed) return true;
    }
    return false;
}

function isAllowedP3Annotation(
    doc: ParsedPdfDocument,
    annotObjNum: number,
    expectedSigObjNum?: number,
): boolean {
    const body = getObjectBody(doc, annotObjNum);
    if (!body || hasDuplicateDictKeys(body)) return false;
    const objType = decodePdfName(extractDictEntry(body, 'Type')?.trim() ?? '');
    const subtype = decodePdfName(extractDictEntry(body, 'Subtype')?.trim() ?? '');
    if (objType && objType !== '/Annot') return false;
    // P=3 does NOT allow adding new non-signature form /Widget fields or active /A / /AA JavaScript actions
    if (subtype === '/Widget') {
        return isAllowedSignatureWidget(doc, annotObjNum, false, expectedSigObjNum);
    }
    if (extractDictEntry(body, 'A') || extractDictEntry(body, 'AA')) {
        return false;
    }
    return Boolean(subtype);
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

function getAppendedRefs(
    signedDoc: ParsedPdfDocument,
    nextDoc: ParsedPdfDocument,
    oldVal: string | undefined,
    newVal: string | undefined,
): { appendOnly: boolean; added: Array<{ objNum: number; genNum: number }> } {
    const oldResolved = oldVal ? resolveValue(signedDoc, oldVal) : undefined;
    const newResolved = newVal ? resolveValue(nextDoc, newVal) : undefined;
    const oldRefs = oldResolved ? parseRefArray(oldResolved) : [];
    const newRefs = newResolved ? parseRefArray(newResolved) : [];

    if (newRefs.length < oldRefs.length) return { appendOnly: false, added: [] };
    const oldSet = new Set(oldRefs.map((r) => `${r.objNum}:${r.genNum}`));
    const newSet = new Set(newRefs.map((r) => `${r.objNum}:${r.genNum}`));
    for (const r of oldRefs) {
        if (!newSet.has(`${r.objNum}:${r.genNum}`)) {
            return { appendOnly: false, added: [] };
        }
    }
    const added = newRefs.filter((r) => !oldSet.has(`${r.objNum}:${r.genNum}`));
    return { appendOnly: true, added };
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

function isAllowedSignatureWidget(
    doc: ParsedPdfDocument,
    widgetObjNum: number,
    requireInvisibleDocTimestamp: boolean,
    expectedSigObjNum?: number,
): boolean {
    const body = getObjectBody(doc, widgetObjNum);
    if (!body || hasDuplicateDictKeys(body)) return false;

    const subtype = decodePdfName(extractDictEntry(body, 'Subtype')?.trim() ?? '');
    const ft = decodePdfName(extractDictEntry(body, 'FT')?.trim() ?? '');
    if (subtype !== '/Widget' || ft !== '/Sig') {
        return false;
    }

    // Bind /V strictly to the verified signature object introduced by this revision (blocks unverified widget overlays)
    const vRaw = extractDictEntry(body, 'V');
    if (!vRaw) return false;
    const vRef = parseRef(vRaw);
    const vObjNum = vRef ? vRef.objNum : widgetObjNum;
    if (expectedSigObjNum !== undefined && vObjNum !== expectedSigObjNum) {
        return false;
    }

    const vVal = resolveValue(doc, vRaw);
    if (!vVal || hasDuplicateDictKeys(vVal)) return false;
    const vType = decodePdfName(extractDictEntry(vVal, 'Type')?.trim() ?? '');
    const vSubFilter = decodePdfName(extractDictEntry(vVal, 'SubFilter')?.trim() ?? '');
    const brRaw = extractDictEntry(vVal, 'ByteRange');
    if (!brRaw || parseNumberArray(brRaw).length !== 4 || !extractDictEntry(vVal, 'Contents')) {
        return false;
    }
    if (vType !== '/Sig' && vType !== '/DocTimeStamp' && vSubFilter !== '/ETSI.RFC3161') {
        return false;
    }

    if (requireInvisibleDocTimestamp) {
        // Fail closed: DocTimeStamp widgets MUST declare an explicit zero-area /Rect [x y x y]
        const rectRaw = resolveValue(doc, extractDictEntry(body, 'Rect'));
        if (!rectRaw) return false;
        const nums = parseNumberArray(rectRaw);
        if (nums.length !== 4 || nums[2]! - nums[0]! !== 0 || nums[3]! - nums[1]! !== 0) {
            return false;
        }
        if (vType !== '/DocTimeStamp' && vSubFilter !== '/ETSI.RFC3161') {
            return false;
        }
    }
    return true;
}

function validateAcroFormAppendOnly(
    signedDoc: ParsedPdfDocument,
    nextDoc: ParsedPdfDocument,
    oldAcroBody: string,
    newAcroBody: string,
    requireInvisibleDocTimestamp: boolean,
    expectedSigObjNum?: number,
): boolean {
    if (!dictOnlyChangedKeys(oldAcroBody, newAcroBody, new Set(['Fields', 'SigFlags']))) {
        return false;
    }
    // Forbid injecting /XFA or /NeedAppearances
    if (extractDictEntry(newAcroBody, 'XFA') && !extractDictEntry(oldAcroBody, 'XFA')) {
        return false;
    }
    const { appendOnly, added } = getAppendedRefs(
        signedDoc,
        nextDoc,
        extractDictEntry(oldAcroBody, 'Fields'),
        extractDictEntry(newAcroBody, 'Fields'),
    );
    if (!appendOnly) return false;
    for (const ref of added) {
        if (!isAllowedSignatureWidget(nextDoc, ref.objNum, requireInvisibleDocTimestamp, expectedSigObjNum)) {
            return false;
        }
    }
    return true;
}

function collectDssReachableObjects(doc: ParsedPdfDocument, dss: ExtractedDssInfo): {
    dictObjs: Set<number>;
    vriObjs: Set<number>;
    arrayObjs: Set<number>;
    streamObjs: Set<number>;
} {
    const dictObjs = new Set<number>();
    const vriObjs = new Set<number>();
    const arrayObjs = new Set<number>();
    const streamObjs = new Set<number>();

    if (!dss.dssRef) return { dictObjs, vriObjs, arrayObjs, streamObjs };
    dictObjs.add(dss.dssRef.objNum);

    const dssBody = getObjectBody(doc, dss.dssRef.objNum);
    if (dssBody) {
        for (const key of ['Certs', 'OCSPs', 'CRLs']) {
            const ref = parseRef(extractDictEntry(dssBody, key) ?? '');
            if (ref) arrayObjs.add(ref.objNum);
        }
        const vriRef = parseRef(extractDictEntry(dssBody, 'VRI') ?? '');
        if (vriRef) dictObjs.add(vriRef.objNum);
    }

    if (dss.vriDictRaw) {
        for (const r of parseRefArray(dss.vriDictRaw)) {
            vriObjs.add(r.objNum);
            const vriEntryBody = getObjectBody(doc, r.objNum);
            if (vriEntryBody) {
                for (const key of ['Cert', 'OCSP', 'CRL']) {
                    const arrRef = parseRef(extractDictEntry(vriEntryBody, key) ?? '');
                    if (arrRef) arrayObjs.add(arrRef.objNum);
                }
                const tsRef = parseRef(extractDictEntry(vriEntryBody, 'TS') ?? '');
                if (tsRef) streamObjs.add(tsRef.objNum);
            }
        }
    }

    for (const r of dss.certsRefs) streamObjs.add(r.objNum);
    for (const r of dss.ocspsRefs) streamObjs.add(r.objNum);
    for (const r of dss.crlsRefs) streamObjs.add(r.objNum);

    return { dictObjs, vriObjs, arrayObjs, streamObjs };
}

/**
 * Validates that every object change between `signedDoc` (ending at `brEnd`) and `nextDoc`
 * is strictly permitted by PDF incremental update rules:
 * - `'dss-only'`: only /DSS, /VRI, DER validation streams, and Catalog /DSS+/Extensions.
 * - `'doc-timestamp'`: only invisible [0 0 0 0] DocTimeStamp widget + AcroForm/Page append + optional DSS.
 * - `'signature'`: adds a new /FT /Sig widget (or fills a previously empty /FT /Sig field),
 *   strictly append-only AcroForm /Fields and Page /Annots (only /Sig widgets), without altering content.
 */
export function validateIncrementalRevision(
    signedDoc: ParsedPdfDocument,
    nextDoc: ParsedPdfDocument,
    brEnd: number,
    mode: RevisionValidationMode,
    options?: RevisionValidationOptions,
): RevisionCheckResult {
    const docMdp = options?.docMdpPermission;
    const expectedSigObjNum = options?.expectedSigObjNum;
    const allowFormFill = mode === 'signature' && (docMdp === 2 || docMdp === 3);
    const allowAnnotations = mode === 'signature' && docMdp === 3;
    // Catalog /Root reference must remain immutable across all revisions
    if (
        nextDoc.rootRef.objNum !== signedDoc.rootRef.objNum ||
        nextDoc.rootRef.genNum !== signedDoc.rootRef.genNum
    ) {
        return { valid: false, reason: 'Trailer /Root reference was altered after signing' };
    }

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

    const requireInvisibleDocTs = mode === 'doc-timestamp';
    const isSigLikeMode = mode === 'signature' || mode === 'doc-timestamp';

    // Validate Catalog /Perms immutability: existing /Perms /DocMDP cannot be modified or deleted,
    // and a later signature MUST NOT retroactively add /Perms /DocMDP (even if /Perms already existed without /DocMDP)
    const oldPerms = resolveValue(signedDoc, extractDictEntry(signedCatalog, 'Perms'));
    const newPerms = resolveValue(nextDoc, extractDictEntry(nextCatalog, 'Perms'));
    if (newPerms && hasDuplicateDictKeys(newPerms)) {
        return { valid: false, reason: 'Catalog /Perms contains duplicate keys' };
    }
    const oldDocMdp = oldPerms ? extractDictEntry(oldPerms, 'DocMDP') : undefined;
    const newDocMdp = newPerms ? extractDictEntry(newPerms, 'DocMDP') : undefined;
    if (oldDocMdp && (!newDocMdp || normalizePdfValue(oldDocMdp) !== normalizePdfValue(newDocMdp))) {
        return { valid: false, reason: 'Existing Catalog /Perms /DocMDP entry was modified or removed' };
    }
    if (!oldDocMdp && newDocMdp) {
        return { valid: false, reason: 'Subsequent revision retroactively added Catalog /Perms /DocMDP after signing' };
    }

    // Always enforce DSS append-only semantics whenever a /DSS existed in signedDoc (covers indirect array rewrites)
    if (signedDss.dssRef) {
        const nextDssBody = nextDss.dssRef ? getObjectBody(nextDoc, nextDss.dssRef.objNum) : undefined;
        if (!nextDssBody || !validateDssAppendOnly(signedDss, nextDss, nextDssBody)) {
            return {
                valid: false,
                reason: 'Existing /DSS validation data was removed or altered after signing',
            };
        }
    }

    // Validate Catalog /AcroForm regardless of inline <-> indirect transitions
    const oldAcroRaw = extractDictEntry(signedCatalog, 'AcroForm');
    const newAcroRaw = extractDictEntry(nextCatalog, 'AcroForm');
    const signedAcroRef = parseRef(oldAcroRaw ?? '');
    const oldAcroBody = resolveValue(signedDoc, oldAcroRaw);
    const newAcroBody = resolveValue(nextDoc, newAcroRaw);
    if (isSigLikeMode && oldAcroBody) {
        if (
            !newAcroBody ||
            !validateAcroFormAppendOnly(
                signedDoc,
                nextDoc,
                oldAcroBody,
                newAcroBody,
                requireInvisibleDocTs,
                expectedSigObjNum,
            )
        ) {
            return { valid: false, reason: 'AcroForm was replaced or modified disallowed entries after signing' };
        }
    } else if (isSigLikeMode && !oldAcroBody && newAcroBody) {
        // Brand-new AcroForm added in this revision: forbid /XFA and verify all fields are valid sig widgets
        if (hasDuplicateDictKeys(newAcroBody) || extractDictEntry(newAcroBody, 'XFA')) {
            return { valid: false, reason: 'New AcroForm contains disallowed /XFA or duplicate keys' };
        }
        const fieldsResolved = resolveValue(nextDoc, extractDictEntry(newAcroBody, 'Fields'));
        for (const ref of fieldsResolved ? parseRefArray(fieldsResolved) : []) {
            if (!isAllowedSignatureWidget(nextDoc, ref.objNum, requireInvisibleDocTs, expectedSigObjNum)) {
                return { valid: false, reason: `New AcroForm added non-signature field ${ref.objNum}` };
            }
        }
    }

    const signedDssObjs = collectDssReachableObjects(signedDoc, signedDss);
    const nextDssObjs = collectDssReachableObjects(nextDoc, nextDss);

    // Ensure /Size did not shrink and NO pre-existing non-free object disappeared (e.g. via a full xref without /Prev)
    if (nextDoc.size < signedDoc.size) {
        return { valid: false, reason: `Trailer /Size shrank after signing (${nextDoc.size} < ${signedDoc.size})` };
    }
    for (const [objNum, signedEntry] of signedDoc.xref.entries()) {
        if (signedEntry.type === 'free') continue;
        const nextEntry = nextDoc.xref.get(objNum);
        if (!nextEntry || nextEntry.type === 'free') {
            return {
                valid: false,
                reason: `Signed object ${objNum} was deleted or omitted from a later xref table`,
            };
        }
    }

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
                mode === 'dss-only'
                    ? ALLOWED_CATALOG_DSS_KEYS
                    : mode === 'doc-timestamp'
                        ? ALLOWED_CATALOG_DOC_TS_KEYS
                        : ALLOWED_CATALOG_SIG_KEYS;
            if (!dictOnlyChangedKeys(signedCatalog, nextCatalog, allowedCatalogKeys)) {
                return { valid: false, reason: 'Catalog modified disallowed keys after signing' };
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
            if (signedDss.dssRef && objNum === signedDss.dssRef.objNum) {
                if (!validateDssAppendOnly(signedDss, nextDss, newBody)) {
                    return { valid: false, reason: 'Rewritten /DSS dictionary removed existing validation data or added invalid keys' };
                }
                sawDssObject = true;
                continue;
            }

            // Rewritten pre-existing /VRI dictionary or /DSS indirect array
            if (signedDssObjs.vriObjs.has(objNum)) {
                if (!isValidStrictDict(newBody, ALLOWED_VRI_KEYS)) {
                    return { valid: false, reason: `Rewritten /VRI object ${objNum} contains disallowed keys` };
                }
                sawDssObject = true;
                continue;
            }
            if (signedDssObjs.dictObjs.has(objNum) || signedDssObjs.arrayObjs.has(objNum)) {
                sawDssObject = true;
                continue;
            }

            if (isSigLikeMode) {
                // Rewritten /AcroForm indirect object (already validated above via oldAcroBody vs newAcroBody)
                if (signedAcroRef && objNum === signedAcroRef.objNum) {
                    continue;
                }

                const oldBody = getObjectBody(signedDoc, objNum);
                // Rewritten /Page object: ONLY /Annots append of valid /FT /Sig widgets (or P=3 annotations) is allowed
                if (oldBody && decodePdfName(extractDictEntry(oldBody, 'Type')?.trim() ?? '') === '/Page') {
                    if (!dictOnlyChangedKeys(oldBody, newBody, new Set(['Annots']))) {
                        return {
                            valid: false,
                            reason: `Page object ${objNum} modified disallowed keys (e.g. /Contents or /Resources) after signing`,
                        };
                    }
                    const { appendOnly, added } = getAppendedRefs(
                        signedDoc,
                        nextDoc,
                        extractDictEntry(oldBody, 'Annots'),
                        extractDictEntry(newBody, 'Annots'),
                    );
                    if (!appendOnly) {
                        return {
                            valid: false,
                            reason: `Page object ${objNum} removed existing annotations after signing`,
                        };
                    }
                    for (const addedAnnot of added) {
                        if (allowAnnotations) {
                            if (!isAllowedP3Annotation(nextDoc, addedAnnot.objNum, expectedSigObjNum)) {
                                return {
                                    valid: false,
                                    reason: `Page object ${objNum} appended disallowed annotation/widget ${addedAnnot.objNum} under DocMDP P=3`,
                                };
                            }
                        } else if (
                            !isAllowedSignatureWidget(
                                nextDoc,
                                addedAnnot.objNum,
                                requireInvisibleDocTs,
                                expectedSigObjNum,
                            )
                        ) {
                            return {
                                valid: false,
                                reason: `Page object ${objNum} appended disallowed non-signature annotation ${addedAnnot.objNum}`,
                            };
                        }
                    }
                    continue;
                }

                // Under DocMDP P=2 or P=3, filling pre-existing unlocked non-ReadOnly form fields (including inherited /FT) is permitted
                if (
                    allowFormFill &&
                    oldBody &&
                    FILLABLE_FORM_FIELD_TYPES.has(resolveInheritedFieldType(signedDoc, objNum, oldBody)) &&
                    dictOnlyChangedKeys(oldBody, newBody, ALLOWED_FORM_FIELD_FILL_KEYS)
                ) {
                    const oldFf = resolveInheritedFieldFlags(signedDoc, objNum, oldBody);
                    const isReadOnly = (oldFf & 1) !== 0;
                    const fieldName = resolveFullyQualifiedFieldName(signedDoc, objNum, oldBody);
                    if (isReadOnly) {
                        return {
                            valid: false,
                            reason: `ReadOnly form field "${fieldName || objNum}" was modified after signing`,
                        };
                    }
                    if (isFieldLockedByFieldMdp(fieldName, options?.fieldMdpLocks)) {
                        return {
                            valid: false,
                            reason: `Form field "${fieldName || objNum}" is locked by /FieldMDP and was modified after signing`,
                        };
                    }
                    continue;
                }

                // Filling a pre-existing EMPTY signature field (/FT /Sig with no prior /V):
                // MUST populate /V with the expected signature object, respect ReadOnly & /FieldMDP, and NEVER move/resize /Rect
                if (
                    mode === 'signature' &&
                    oldBody &&
                    resolveInheritedFieldType(signedDoc, objNum, oldBody) === '/Sig' &&
                    !extractDictEntry(oldBody, 'V')
                ) {
                    const oldFf = resolveInheritedFieldFlags(signedDoc, objNum, oldBody);
                    const fieldName = resolveFullyQualifiedFieldName(signedDoc, objNum, oldBody);
                    if ((oldFf & 1) !== 0) {
                        return {
                            valid: false,
                            reason: `ReadOnly empty signature field "${fieldName || objNum}" was modified after signing`,
                        };
                    }
                    if (isFieldLockedByFieldMdp(fieldName, options?.fieldMdpLocks)) {
                        return {
                            valid: false,
                            reason: `Empty signature field "${fieldName || objNum}" is locked by /FieldMDP`,
                        };
                    }
                    const newVRaw = extractDictEntry(newBody, 'V');
                    const newVRef = newVRaw ? parseRef(newVRaw) : undefined;
                    const newVObjNum = newVRef ? newVRef.objNum : objNum;
                    const filledV = resolveValue(nextDoc, newVRaw);
                    const brRaw = filledV ? extractDictEntry(filledV, 'ByteRange') : undefined;
                    const hasRealSig =
                        Boolean(filledV) &&
                        !hasDuplicateDictKeys(filledV!) &&
                        Boolean(brRaw && parseNumberArray(brRaw).length === 4) &&
                        Boolean(extractDictEntry(filledV!, 'Contents')) &&
                        (expectedSigObjNum === undefined || newVObjNum === expectedSigObjNum);
                    if (hasRealSig && dictOnlyChangedKeys(oldBody, newBody, ALLOWED_EMPTY_SIG_FILL_KEYS)) {
                        continue;
                    }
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
            if (nextDssObjs.vriObjs.has(objNum)) {
                const body = getObjectBody(nextDoc, objNum);
                if (!body || !isValidStrictDict(body, ALLOWED_VRI_KEYS)) {
                    return { valid: false, reason: `New /VRI object ${objNum} contains invalid keys` };
                }
                sawDssObject = true;
                continue;
            }
            if (nextDssObjs.dictObjs.has(objNum) || nextDssObjs.arrayObjs.has(objNum)) {
                sawDssObject = true;
                continue;
            }
            if (nextDssObjs.streamObjs.has(objNum)) {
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
            // Repeated addLtv() updates after the last signature may leave superseded /VRI dicts
            // from an earlier DSS-only update: allow them ONLY if they are strictly valid VRI dicts
            const orphanBody = getObjectBody(nextDoc, objNum);
            if (orphanBody && isValidStrictDict(orphanBody, ALLOWED_VRI_KEYS)) {
                sawDssObject = true;
                continue;
            }
            return {
                valid: false,
                reason: `Unexpected new object ${objNum} in DSS-only trailing update`,
            };
        }

        // In 'signature' / 'doc-timestamp' modes, reject newly allocated non-signature annotations (decoding #XX escapes)
        const newObjBody = getObjectBody(nextDoc, objNum);
        if (newObjBody) {
            const objType = decodePdfName(extractDictEntry(newObjBody, 'Type')?.trim() ?? '');
            const objSubtype = decodePdfName(extractDictEntry(newObjBody, 'Subtype')?.trim() ?? '');
            const nonSigAnnotSubtypes = new Set([
                '/FreeText',
                '/Stamp',
                '/Square',
                '/Circle',
                '/Line',
                '/Polygon',
                '/PolyLine',
                '/Ink',
                '/Link',
                '/Text',
                '/Popup',
                '/Highlight',
                '/Underline',
                '/Squiggly',
                '/StrikeOut',
                '/Caret',
                '/FileAttachment',
                '/Redact',
            ]);
            if (objType === '/Annot' || nonSigAnnotSubtypes.has(objSubtype)) {
                if (allowAnnotations) {
                    if (!isAllowedP3Annotation(nextDoc, objNum, expectedSigObjNum)) {
                        return {
                            valid: false,
                            reason: `Disallowed annotation/action object ${objNum} (${objSubtype || objType}) added under DocMDP P=3`,
                        };
                    }
                } else if (!isAllowedSignatureWidget(nextDoc, objNum, requireInvisibleDocTs, expectedSigObjNum)) {
                    return {
                        valid: false,
                        reason: `Disallowed annotation object ${objNum} (${objSubtype || objType}) added after signing`,
                    };
                }
            }
        }
    }

    if (mode === 'dss-only' && !sawDssObject) {
        return { valid: false, reason: 'Trailing update contained no /DSS objects' };
    }
    return { valid: true };
}
