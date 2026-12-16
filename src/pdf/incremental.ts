import { createHash } from 'node:crypto';
import { PadesError } from '../errors.js';
import type { FieldMdpOptions, ValidationDataBundle, VisibleSignatureOptions } from '../pades/types.js';
import {
    buildEmptyAppearance,
    buildVisibleSignatureAppearance,
    type PdfIndirectObject,
} from './appearance.js';
import {
    collectPageRefs,
    encodePdfTextString,
    extractDictEntry,
    extractDssInfo,
    extractExistingSignatures,
    findEmptySignatureField,
    formatPdfDate,
    getObjectBody,
    getPageDimensions,
    getStreamBytes,
    parsePdfDocument,
    parseRef,
    parseRefArray,
    resolveValue,
    setDictEntry,
    type ParsedPdfDocument,
    type PdfRef,
} from './parser.js';
import { detectPdfAInfo } from './pdfa.js';
import { decodePdfName, findDictStart, hasDuplicateDictKeys, isPdfNull } from './dict.js';

const BYTERANGE_PLACEHOLDER = '[0 0000000000 0000000000 0000000000]';

export interface PrepareSignatureOptions {
    /** /Type value: 'Sig' for PAdES signature, 'DocTimeStamp' for B-LTA document timestamp */
    type: 'Sig' | 'DocTimeStamp';
    /** /SubFilter value: 'ETSI.CAdES.detached', 'adbe.pkcs7.detached', or 'ETSI.RFC3161' */
    subFilter: 'ETSI.CAdES.detached' | 'adbe.pkcs7.detached' | 'ETSI.RFC3161';
    /** Unique signature field name (/T) */
    fieldName: string;
    /** Reserved byte length for the CMS/Timestamp DER (hex length = 2 * signatureLength) */
    signatureLength: number;
    reason?: string;
    location?: string;
    contactInfo?: string;
    name?: string;
    signingDate?: Date;
    visible?: VisibleSignatureOptions;
    defaultVisibleTextLines?: string[];
    /** Optional ISO 32000-1 /DocMDP certification permission level (1, 2, or 3) */
    docMdpPermission?: 1 | 2 | 3;
    /** Optional ISO 32000-1 /FieldMDP + /Lock field-locking policy */
    fieldMdp?: FieldMdpOptions;
    /** Enables strict PDF/A-safe signing mode (ISO 19005-1/2/3) */
    pdfA?: boolean;
}

export interface PreparedSignaturePdf {
    /** PDF buffer with exact /ByteRange already patched and zero-filled /Contents placeholder */
    buffer: Buffer;
    /** Exact ByteRange [0, len1, offset2, len2] */
    byteRange: [number, number, number, number];
    /** Byte offset of the opening '<' of /Contents */
    contentsHexStart: number;
    /** Number of hex characters inside <...> */
    contentsHexLength: number;
    /** Reserved byte length for DER */
    signatureLength: number;
}

/**
 * Appends a genuine PDF incremental update containing a new signature field, widget annotation,
 * and signature dictionary placeholder without modifying a single byte of the original PDF.
 */
export function prepareIncrementalSignature(
    originalPdf: Buffer,
    options: PrepareSignatureOptions,
): PreparedSignaturePdf {
    const doc = parsePdfDocument(originalPdf);
    if (doc.isEncrypted) {
        throw new PadesError('Encrypted PDFs (/Encrypt) are not supported for signing', {
            code: 'ENCRYPTED_PDF_UNSUPPORTED',
        });
    }

    // Enforce ISO 32000-1 /DocMDP certification rules before modifying the document
    const existingSigs = extractExistingSignatures(doc);
    if (options.type === 'Sig') {
        const lockedByP1 = existingSigs.some((s) => s.docMdpPermission === 1);
        if (lockedByP1) {
            throw new PadesError(
                'Document is certified with DocMDP P=1 (no changes permitted); cannot add another signature',
                { code: 'DOCMDP_VIOLATION' },
            );
        }
        if (options.docMdpPermission !== undefined && existingSigs.length > 0) {
            throw new PadesError(
                'Cannot add a DocMDP certification signature to a document that already contains signatures',
                { code: 'DOCMDP_VIOLATION' },
            );
        }
    }

    let nextObjNum = doc.maxObjNum + 1;
    const allocateObjNum = (): number => nextObjNum++;

    const pages = collectPageRefs(doc);
    if (pages.length === 0) {
        throw new Error('PDF contains no pages');
    }

    const pageIndex = options.visible?.pageIndex ?? 0;
    if (pageIndex < 0 || pageIndex >= pages.length) {
        throw new Error(`Invalid visible signature pageIndex ${pageIndex} (document has ${pages.length} pages)`);
    }
    const targetPageRef = pages[pageIndex]!;

    // Check whether `options.fieldName` targets a pre-existing EMPTY /FT /Sig field (ISO 32000-1 §12.7.4.5)
    const existingEmptyField =
        options.type === 'Sig' ? findEmptySignatureField(doc, options.fieldName) : undefined;

    const newObjects: PdfIndirectObject[] = [];

    // Resolve visible signature coordinates into PDF bottom-left points (accounting for page /Rotate)
    let resolvedVisibleRect: [number, number, number, number] | undefined;
    let appearanceBoxSize: [number, number] | undefined;
    let pageRotate = 0;
    if (options.visible) {
        const pageDims = getPageDimensions(doc, targetPageRef);
        pageRotate = pageDims.rotate;
        const isSwapped = pageRotate === 90 || pageRotate === 270;
        const viewW = isSwapped ? pageDims.height : pageDims.width;
        const viewH = isSwapped ? pageDims.width : pageDims.height;

        let [x, y, w, h] = options.visible.rect;
        if (options.visible.units === 'percent') {
            x = x * viewW;
            y = y * viewH;
            w = w * viewW;
            h = h * viewH;
        }
        // Convert visual coordinates to visual bottom-left (vx, vy)
        const vx = x;
        const vy = options.visible.origin === 'top-left' ? viewH - y - h : y;
        appearanceBoxSize = [Number(w.toFixed(2)), Number(h.toFixed(2))];

        // Map visual bottom-left rectangle into unrotated PDF user space (ISO 32000 /Rotate is clockwise)
        let pdfX: number;
        let pdfY: number;
        let pdfW: number;
        let pdfH: number;
        if (pageRotate === 90) {
            pdfX = pageDims.originX + (pageDims.width - vy - h);
            pdfY = pageDims.originY + vx;
            pdfW = h;
            pdfH = w;
        } else if (pageRotate === 180) {
            pdfX = pageDims.originX + (pageDims.width - vx - w);
            pdfY = pageDims.originY + (pageDims.height - vy - h);
            pdfW = w;
            pdfH = h;
        } else if (pageRotate === 270) {
            pdfX = pageDims.originX + vy;
            pdfY = pageDims.originY + (pageDims.height - vx - w);
            pdfW = h;
            pdfH = w;
        } else {
            pdfX = pageDims.originX + vx;
            pdfY = pageDims.originY + vy;
            pdfW = w;
            pdfH = h;
        }
        resolvedVisibleRect = [
            Number(pdfX.toFixed(2)),
            Number(pdfY.toFixed(2)),
            Number(pdfW.toFixed(2)),
            Number(pdfH.toFixed(2)),
        ];
    } else if (existingEmptyField?.rect) {
        const [llx, lly, urx, ury] = existingEmptyField.rect;
        const w = Math.abs(urx - llx);
        const h = Math.abs(ury - lly);
        if (w > 0 && h > 0) {
            appearanceBoxSize = [Number(w.toFixed(2)), Number(h.toFixed(2))];
            resolvedVisibleRect = [llx, lly, w, h];
        }
    }

    // Auto-detect PDF/A XMP metadata (UTF-8 & UTF-16) when options.pdfA is not explicitly specified
    const pdfAInfo = detectPdfAInfo(doc);
    const detectedPdfA = options.pdfA !== undefined ? options.pdfA : pdfAInfo.isPdfA;
    const isPdfA1 = pdfAInfo.isPdfA && pdfAInfo.part === 1;
    const declareExtension = !isPdfA1 && options.subFilter !== 'adbe.pkcs7.detached';

    // 1. Appearance stream (/AP /N) — visible appearance or empty Form XObject (ISO 19005 PDF/A compliance)
    let appearanceObjNum: number;
    if (options.visible && resolvedVisibleRect && appearanceBoxSize) {
        const ap = buildVisibleSignatureAppearance(
            { ...options.visible, rect: [0, 0, appearanceBoxSize[0], appearanceBoxSize[1]] },
            allocateObjNum,
            options.defaultVisibleTextLines ?? [],
            detectedPdfA,
            pageRotate,
        );
        appearanceObjNum = ap.appearanceObjNum;
        newObjects.push(...ap.objects);
    } else {
        const emptyAp = buildEmptyAppearance(allocateObjNum);
        appearanceObjNum = emptyAp.appearanceObjNum;
        newObjects.push(...emptyAp.objects);
    }

    // 2. Signature dictionary (/Type /Sig or /Type /DocTimeStamp)
    const sigObjNum = allocateObjNum();
    const hexZeros = '0'.repeat(options.signatureLength * 2);
    const sigEntries: string[] = [
        `/Type /${options.type}`,
        '/Filter /Adobe.PPKLite',
        `/SubFilter /${options.subFilter}`,
        `/ByteRange ${BYTERANGE_PLACEHOLDER}`,
        `/Contents <${hexZeros}>`,
    ];
    let lockDictStr: string | undefined;
    if (options.type === 'Sig') {
        if (options.signingDate) {
            sigEntries.push(`/M ${formatPdfDate(options.signingDate)}`);
        }
        if (options.reason) {
            sigEntries.push(`/Reason ${encodePdfTextString(options.reason)}`);
        }
        if (options.location) {
            sigEntries.push(`/Location ${encodePdfTextString(options.location)}`);
        }
        if (options.contactInfo) {
            sigEntries.push(`/ContactInfo ${encodePdfTextString(options.contactInfo)}`);
        }
        if (options.name) {
            sigEntries.push(`/Name ${encodePdfTextString(options.name)}`);
        }

        const sigRefs: string[] = [];
        if (options.docMdpPermission !== undefined) {
            sigRefs.push(
                `<< /Type /SigRef /TransformMethod /DocMDP ` +
                    `/TransformParams << /Type /TransformParams /P ${options.docMdpPermission} /V /1.2 >> ` +
                    `/Data ${doc.rootRef.objNum} ${doc.rootRef.genNum} R >>`,
            );
        }
        if (options.fieldMdp) {
            const { action, fields } = options.fieldMdp;
            if ((action === 'Include' || action === 'Exclude') && (!fields || fields.length === 0)) {
                throw new PadesError(
                    `fieldMdp.action="${action}" requires a non-empty fieldMdp.fields array`,
                    { code: 'CONFIGURATION_ERROR' },
                );
            }
            // ISO 32000-1 Tables 233 & 256: /Fields MUST be omitted when /Action is /All; /Data is required for /FieldMDP
            const fieldsEntry =
                action !== 'All' && fields && fields.length > 0
                    ? ` /Fields [${fields.map((f) => encodePdfTextString(f)).join(' ')}]`
                    : '';
            sigRefs.push(
                `<< /Type /SigRef /TransformMethod /FieldMDP ` +
                    `/TransformParams << /Type /TransformParams /Action /${action}${fieldsEntry} /V /1.2 >> ` +
                    `/Data ${doc.rootRef.objNum} ${doc.rootRef.genNum} R >>`,
            );
            // ISO 32000-1 Table 232: /Lock SHALL be an indirect reference to a SigFieldLock dictionary
            const lockObjNum = allocateObjNum();
            newObjects.push({
                objNum: lockObjNum,
                content: Buffer.from(`<< /Type /SigFieldLock /Action /${action}${fieldsEntry} >>`, 'latin1'),
            });
            lockDictStr = `${lockObjNum} 0 R`;
        }
        if (sigRefs.length > 0) {
            sigEntries.push(`/Reference [${sigRefs.join(' ')}]`);
        }
    }
    newObjects.push({
        objNum: sigObjNum,
        content: Buffer.from(`<<\n${sigEntries.join('\n')}\n>>`, 'latin1'),
    });

    // 3. Signature Field + Widget Annotation: either fill pre-existing empty /FT /Sig field OR create a new widget
    if (existingEmptyField) {
        let updatedFieldBody = setDictEntry(existingEmptyField.body, 'V', `${sigObjNum} 0 R`);
        updatedFieldBody = setDictEntry(updatedFieldBody, 'AP', `<< /N ${appearanceObjNum} 0 R >>`);
        if (lockDictStr) {
            updatedFieldBody = setDictEntry(updatedFieldBody, 'Lock', lockDictStr);
        }
        newObjects.push({
            objNum: existingEmptyField.objNum,
            content: Buffer.from(updatedFieldBody, 'latin1'),
        });

        // Ensure AcroForm /SigFlags 3 (SignaturesExist | AppendOnly) and update Catalog if /Perms or /Extensions changes
        const catalogBody = getObjectBody(doc, doc.rootRef.objNum);
        if (catalogBody) {
            let updatedCatalogBody = catalogBody;
            let catalogModified = false;

            const existingAcroVal = extractDictEntry(catalogBody, 'AcroForm');
            if (existingAcroVal) {
                const acroRef = parseRef(existingAcroVal);
                const acroBody = acroRef ? getObjectBody(doc, acroRef.objNum) : existingAcroVal;
                if (acroBody && extractDictEntry(acroBody, 'SigFlags')?.trim() !== '3') {
                    const updatedAcro = setDictEntry(acroBody, 'SigFlags', '3');
                    if (acroRef) {
                        newObjects.push({
                            objNum: acroRef.objNum,
                            content: Buffer.from(updatedAcro, 'latin1'),
                        });
                    } else {
                        updatedCatalogBody = setDictEntry(updatedCatalogBody, 'AcroForm', updatedAcro);
                        catalogModified = true;
                    }
                }
            }

            if (declareExtension) {
                const withExt = mergePadesExtension(doc, updatedCatalogBody, options.type);
                if (withExt !== updatedCatalogBody) {
                    updatedCatalogBody = withExt;
                    catalogModified = true;
                }
            }
            if (options.docMdpPermission !== undefined) {
                const existingPerms = resolveValue(doc, extractDictEntry(updatedCatalogBody, 'Perms'));
                const mergedPerms =
                    existingPerms && existingPerms.trim().startsWith('<<')
                        ? setDictEntry(existingPerms, 'DocMDP', `${sigObjNum} 0 R`)
                        : `<< /DocMDP ${sigObjNum} 0 R >>`;
                updatedCatalogBody = setDictEntry(updatedCatalogBody, 'Perms', mergedPerms);
                catalogModified = true;
            }
            if (catalogModified) {
                newObjects.push({
                    objNum: doc.rootRef.objNum,
                    content: Buffer.from(updatedCatalogBody, 'latin1'),
                });
            }
        }
    } else {
        const widgetObjNum = allocateObjNum();
        let rectStr = '[0 0 0 0]';
        if (resolvedVisibleRect) {
            const [x, y, w, h] = resolvedVisibleRect;
            rectStr = `[${x} ${y} ${Number((x + w).toFixed(2))} ${Number((y + h).toFixed(2))}]`;
        }
        const widgetEntries: string[] = [
            '/Type /Annot',
            '/Subtype /Widget',
            '/FT /Sig',
            `/T ${encodePdfTextString(options.fieldName)}`,
            `/V ${sigObjNum} 0 R`,
            `/Rect ${rectStr}`,
            '/F 132', // Print (4) + Locked (128)
            `/P ${targetPageRef.objNum} ${targetPageRef.genNum} R`,
            `/AP << /N ${appearanceObjNum} 0 R >>`,
        ];
        if (lockDictStr) {
            widgetEntries.push(`/Lock ${lockDictStr}`);
        }
        newObjects.push({
            objNum: widgetObjNum,
            content: Buffer.from(`<<\n${widgetEntries.join('\n')}\n>>`, 'latin1'),
        });

        // 4. Update target Page /Annots to include the new widget
        const pageBody = getObjectBody(doc, targetPageRef.objNum);
        if (!pageBody) {
            throw new Error(`Could not resolve target page object ${targetPageRef.objNum}`);
        }
        const existingAnnotsVal = extractDictEntry(pageBody, 'Annots');
        let existingAnnotRefs: PdfRef[] = [];
        if (existingAnnotsVal) {
            const ref = parseRef(existingAnnotsVal);
            const resolved = ref ? getObjectBody(doc, ref.objNum) : existingAnnotsVal;
            if (resolved) {
                existingAnnotRefs = parseRefArray(resolved);
            }
        }
        const updatedAnnotsArray =
            '[' +
            [...existingAnnotRefs.map((r) => `${r.objNum} ${r.genNum} R`), `${widgetObjNum} 0 R`].join(' ') +
            ']';
        const updatedPageBody = setDictEntry(pageBody, 'Annots', updatedAnnotsArray);
        newObjects.push({
            objNum: targetPageRef.objNum,
            content: Buffer.from(updatedPageBody, 'latin1'),
        });

        // 5. Update Catalog & AcroForm (preserving all existing fields for multi-signing)
        const catalogBody = getObjectBody(doc, doc.rootRef.objNum);
        if (!catalogBody) {
            throw new Error(`Could not resolve Catalog object ${doc.rootRef.objNum}`);
        }
        const existingAcroVal = extractDictEntry(catalogBody, 'AcroForm');
        let updatedCatalogBody = catalogBody;

        if (existingAcroVal) {
            const acroRef = parseRef(existingAcroVal);
            const acroBody = acroRef ? getObjectBody(doc, acroRef.objNum) : existingAcroVal;
            let catalogModified = false;
            if (acroBody) {
                const fieldsVal = extractDictEntry(acroBody, 'Fields');
                let existingFieldRefs: PdfRef[] = [];
                if (fieldsVal) {
                    const fRef = parseRef(fieldsVal);
                    const fResolved = fRef ? getObjectBody(doc, fRef.objNum) : fieldsVal;
                    if (fResolved) {
                        existingFieldRefs = parseRefArray(fResolved);
                    }
                }
                const newFieldsArr =
                    '[' +
                    [...existingFieldRefs.map((r) => `${r.objNum} ${r.genNum} R`), `${widgetObjNum} 0 R`].join(' ') +
                    ']';
                let updatedAcro = setDictEntry(acroBody, 'Fields', newFieldsArr);
                updatedAcro = setDictEntry(updatedAcro, 'SigFlags', '3');

                if (acroRef) {
                    newObjects.push({
                        objNum: acroRef.objNum,
                        content: Buffer.from(updatedAcro, 'latin1'),
                    });
                } else {
                    updatedCatalogBody = setDictEntry(updatedCatalogBody, 'AcroForm', updatedAcro);
                    catalogModified = true;
                }
            }
            if (declareExtension) {
                const withExt = mergePadesExtension(doc, updatedCatalogBody, options.type);
                if (withExt !== updatedCatalogBody) {
                    updatedCatalogBody = withExt;
                    catalogModified = true;
                }
            }
            if (options.docMdpPermission !== undefined) {
                const existingPerms = resolveValue(doc, extractDictEntry(updatedCatalogBody, 'Perms'));
                const mergedPerms =
                    existingPerms && existingPerms.trim().startsWith('<<')
                        ? setDictEntry(existingPerms, 'DocMDP', `${sigObjNum} 0 R`)
                        : `<< /DocMDP ${sigObjNum} 0 R >>`;
                updatedCatalogBody = setDictEntry(updatedCatalogBody, 'Perms', mergedPerms);
                catalogModified = true;
            }
            if (catalogModified) {
                newObjects.push({
                    objNum: doc.rootRef.objNum,
                    content: Buffer.from(updatedCatalogBody, 'latin1'),
                });
            }
        } else {
            const acroObjNum = allocateObjNum();
            newObjects.push({
                objNum: acroObjNum,
                content: Buffer.from(`<<\n/Fields [${widgetObjNum} 0 R]\n/SigFlags 3\n>>`, 'latin1'),
            });
            updatedCatalogBody = setDictEntry(updatedCatalogBody, 'AcroForm', `${acroObjNum} 0 R`);
            if (declareExtension) {
                updatedCatalogBody = mergePadesExtension(doc, updatedCatalogBody, options.type);
            }
            if (options.docMdpPermission !== undefined) {
                const existingPerms = resolveValue(doc, extractDictEntry(updatedCatalogBody, 'Perms'));
                const mergedPerms =
                    existingPerms && existingPerms.trim().startsWith('<<')
                        ? setDictEntry(existingPerms, 'DocMDP', `${sigObjNum} 0 R`)
                        : `<< /DocMDP ${sigObjNum} 0 R >>`;
                updatedCatalogBody = setDictEntry(updatedCatalogBody, 'Perms', mergedPerms);
            }
            newObjects.push({
                objNum: doc.rootRef.objNum,
                content: Buffer.from(updatedCatalogBody, 'latin1'),
            });
        }
    }

    // 6. Append incremental update with matching xref style (classic table vs xref stream)
    const fullBuffer = appendIncrementalUpdate(doc, newObjects, allocateObjNum);

    // 7. Locate the placeholder specifically inside `sigObjNum` (immune to placeholder text inside appearance streams)
    const tailStart = originalPdf.length;
    const sigObjHeader = Buffer.from(`${sigObjNum} 0 obj\n`, 'latin1');
    const sigObjPos = fullBuffer.indexOf(sigObjHeader, tailStart);
    if (sigObjPos === -1) {
        throw new PadesError('Internal error: signature object not found in incremental update', {
            code: 'INVALID_PDF',
        });
    }
    const brPlaceholderBuf = Buffer.from(BYTERANGE_PLACEHOLDER, 'ascii');
    const brPos = fullBuffer.indexOf(brPlaceholderBuf, sigObjPos);
    if (brPos === -1) {
        throw new PadesError('Internal error: ByteRange placeholder not found in incremental update', {
            code: 'INVALID_PDF',
        });
    }

    const contentsMarker = Buffer.from('/Contents <', 'ascii');
    const contentsMarkerPos = fullBuffer.indexOf(contentsMarker, brPos);
    if (contentsMarkerPos === -1) {
        throw new Error('Internal error: /Contents placeholder not found in incremental update');
    }

    const contentsHexStart = contentsMarkerPos + contentsMarker.length; // byte right after '<'
    const contentsHexLength = options.signatureLength * 2;
    const contentsEnd = contentsHexStart + contentsHexLength + 1; // byte right after '>'

    // ByteRange covers [0, '<' offset, byte after '>', remaining length to EOF]
    const offset1 = 0;
    const len1 = contentsHexStart - 1; // excludes '<'
    const offset2 = contentsEnd; // starts right after '>'
    const len2 = fullBuffer.length - offset2;
    const byteRange: [number, number, number, number] = [offset1, len1, offset2, len2];

    const brReplacement = `[${offset1} ${len1} ${offset2} ${len2}]`;
    if (brReplacement.length > BYTERANGE_PLACEHOLDER.length) {
        throw new Error(`Formatted ByteRange "${brReplacement}" exceeds placeholder length`);
    }
    const brPadded = brReplacement.padEnd(BYTERANGE_PLACEHOLDER.length, ' ');
    fullBuffer.write(brPadded, brPos, 'ascii');

    return {
        buffer: fullBuffer,
        byteRange,
        contentsHexStart,
        contentsHexLength,
        signatureLength: options.signatureLength,
    };
}

/**
 * Extracts the exact concatenated byte ranges covered by a signature's /ByteRange.
 */
export function extractSignedBytes(pdf: Buffer, byteRange: [number, number, number, number]): Buffer {
    const [o1, l1, o2, l2] = byteRange;
    return Buffer.concat([pdf.subarray(o1, o1 + l1), pdf.subarray(o2, o2 + l2)]);
}

/**
 * Writes a DER-encoded CMS signature or RFC 3161 timestamp token into the prepared PDF placeholder.
 */
export function injectSignatureIntoPreparedPdf(
    prepared: PreparedSignaturePdf,
    cmsDer: Buffer,
): Buffer {
    if (cmsDer.length > prepared.signatureLength) {
        throw new PadesError(
            `CMS signature (${cmsDer.length} bytes) exceeds reserved signatureLength (${prepared.signatureLength} bytes). ` +
                'Increase options.signatureLength.',
            { code: 'PLACEHOLDER_OVERFLOW' },
        );
    }
    const out = Buffer.from(prepared.buffer);
    const hex = cmsDer.toString('hex').toUpperCase().padEnd(prepared.contentsHexLength, '0');
    out.write(hex, prepared.contentsHexStart, 'ascii');
    return out;
}

export interface VriEntryInput {
    /** Uppercase SHA-1 hex of the version-specific /Contents input */
    vriKey: string;
    certs: Buffer[];
    ocsps: Buffer[];
    crls: Buffer[];
}

/**
 * Appends a PDF incremental update adding or updating the /DSS (Document Security Store)
 * dictionary in the PDF Catalog for PAdES B-LT / B-LTA (ETSI EN 319 142-1 §5.4.2).
 */
export function appendDssIncrementalUpdate(
    originalPdf: Buffer,
    bundle: ValidationDataBundle,
    vriEntries: VriEntryInput[] = [],
): Buffer {
    const doc = parsePdfDocument(originalPdf);
    if (doc.isEncrypted) {
        throw new PadesError('Encrypted PDFs (/Encrypt) are not supported for LTV/DSS updates', {
            code: 'ENCRYPTED_PDF_UNSUPPORTED',
        });
    }
    let nextObjNum = doc.maxObjNum + 1;
    const allocateObjNum = (): number => nextObjNum++;

    const newObjects: PdfIndirectObject[] = [];
    const existingDss = extractDssInfo(doc);

    const makeStreamObj = (data: Buffer): number => {
        const objNum = allocateObjNum();
        const header = Buffer.from(`<< /Length ${data.length} >>\nstream\n`, 'latin1');
        const footer = Buffer.from('\nendstream', 'latin1');
        newObjects.push({
            objNum,
            content: Buffer.concat([header, data, footer]),
        });
        return objNum;
    };

    // Pre-populate streamCache with existing /DSS streams so repeated addLtv() calls never re-embed duplicates
    const streamCache = new Map<string, number>();
    const existingCertObjNums = new Set<number>();
    const existingOcspObjNums = new Set<number>();
    const existingCrlObjNums = new Set<number>();
    const indexExistingStreams = (refs: PdfRef[], targetSet: Set<number>): void => {
        for (const r of refs) {
            targetSet.add(r.objNum);
            const bytes = getStreamBytes(doc, r.objNum);
            if (bytes && bytes.length > 0) {
                streamCache.set(bytes.toString('hex'), r.objNum);
            }
        }
    };
    indexExistingStreams(existingDss.certsRefs, existingCertObjNums);
    indexExistingStreams(existingDss.ocspsRefs, existingOcspObjNums);
    indexExistingStreams(existingDss.crlsRefs, existingCrlObjNums);

    const getOrCreateStream = (data: Buffer): number => {
        const key = data.toString('hex');
        const existing = streamCache.get(key);
        if (existing !== undefined) return existing;
        const created = makeStreamObj(data);
        streamCache.set(key, created);
        return created;
    };

    const mergeUniqueRefs = (existingRefs: PdfRef[], existingSet: Set<number>, items: Buffer[]): string[] => {
        const out = existingRefs.map((r) => `${r.objNum} ${r.genNum} R`);
        const seen = new Set(existingSet);
        for (const item of items) {
            const objNum = getOrCreateStream(item);
            if (!seen.has(objNum)) {
                seen.add(objNum);
                out.push(`${objNum} 0 R`);
            }
        }
        return out;
    };

    const allCertRefs = mergeUniqueRefs(existingDss.certsRefs, existingCertObjNums, bundle.certs);
    const allOcspRefs = mergeUniqueRefs(existingDss.ocspsRefs, existingOcspObjNums, bundle.ocsps);
    const allCrlRefs = mergeUniqueRefs(existingDss.crlsRefs, existingCrlObjNums, bundle.crls);

    // Retain existing VRI time-stamps instead of adding a second time source.
    let vriDictStr = existingDss.vriDictRaw ?? '<< >>';
    const tuDateStr = formatPdfDate(new Date());
    for (const vri of vriEntries) {
        const keyUpper = vri.vriKey.toUpperCase();
        const existingVriEntryRaw = extractDictEntry(vriDictStr, keyUpper);
        const existingVriEntryBody = existingVriEntryRaw
            ? resolveValue(doc, existingVriEntryRaw)
            : undefined;

        const existingVriCerts = existingVriEntryBody
            ? parseRefArray(resolveValue(doc, extractDictEntry(existingVriEntryBody, 'Cert')) ?? '')
            : [];
        const existingVriOcsps = existingVriEntryBody
            ? parseRefArray(resolveValue(doc, extractDictEntry(existingVriEntryBody, 'OCSP')) ?? '')
            : [];
        const existingVriCrls = existingVriEntryBody
            ? parseRefArray(resolveValue(doc, extractDictEntry(existingVriEntryBody, 'CRL')) ?? '')
            : [];

        const mergeVriRefs = (prev: PdfRef[], nextBufs: Buffer[]): string[] => {
            const seen = new Set(prev.map((r) => r.objNum));
            const out = prev.map((r) => `${r.objNum} ${r.genNum} R`);
            for (const b of nextBufs) {
                const objNum = getOrCreateStream(b);
                if (!seen.has(objNum)) {
                    seen.add(objNum);
                    out.push(`${objNum} 0 R`);
                }
            }
            return out;
        };

        const vriCerts = mergeVriRefs(existingVriCerts, vri.certs);
        const vriOcsps = mergeVriRefs(existingVriOcsps, vri.ocsps);
        const vriCrls = mergeVriRefs(existingVriCrls, vri.crls);

        const vriFields: string[] = [];
        const type = existingVriEntryBody && extractDictEntry(existingVriEntryBody, 'Type');
        const timestamp = existingVriEntryBody && extractDictEntry(existingVriEntryBody, 'TS');
        if (type) vriFields.push(`/Type ${type}`);
        if (vriCerts.length > 0) vriFields.push(`/Cert [${vriCerts.join(' ')}]`);
        if (vriOcsps.length > 0) vriFields.push(`/OCSP [${vriOcsps.join(' ')}]`);
        if (vriCrls.length > 0) vriFields.push(`/CRL [${vriCrls.join(' ')}]`);
        const resolvedTimestamp = timestamp && resolveValue(doc, timestamp);
        vriFields.push(resolvedTimestamp && !isPdfNull(resolvedTimestamp) ? `/TS ${timestamp}` : `/TU ${tuDateStr}`);

        const vriEntryObjNum = allocateObjNum();
        newObjects.push({
            objNum: vriEntryObjNum,
            content: Buffer.from(`<<\n${vriFields.join('\n')}\n>>`, 'latin1'),
        });
        vriDictStr = setDictEntry(vriDictStr, keyUpper, `${vriEntryObjNum} 0 R`);
    }

    const dssFields: string[] = [];
    if (allCertRefs.length > 0) dssFields.push(`/Certs [${allCertRefs.join(' ')}]`);
    if (allOcspRefs.length > 0) dssFields.push(`/OCSPs [${allOcspRefs.join(' ')}]`);
    if (allCrlRefs.length > 0) dssFields.push(`/CRLs [${allCrlRefs.join(' ')}]`);
    if (vriEntries.length > 0 || existingDss.vriKeys.length > 0) {
        dssFields.push(`/VRI ${vriDictStr}`);
    }

    const dssObjNum = existingDss.dssRef ? existingDss.dssRef.objNum : allocateObjNum();
    newObjects.push({
        objNum: dssObjNum,
        content: Buffer.from(`<<\n${dssFields.join('\n')}\n>>`, 'latin1'),
    });

    // Update the catalog to reference /DSS and declare the validation extensions.
    const catalogBody = getObjectBody(doc, doc.rootRef.objNum);
    if (!catalogBody) {
        throw new Error('Could not resolve PDF Catalog for DSS update');
    }
    let updatedCatalog = catalogBody;
    let catalogChanged = false;
    if (!existingDss.dssRef) {
        updatedCatalog = setDictEntry(updatedCatalog, 'DSS', `${dssObjNum} 0 R`);
        catalogChanged = true;
    }
    const dssPdfAInfo = detectPdfAInfo(doc);
    const isDssPdfA1 = dssPdfAInfo.isPdfA && dssPdfAInfo.part === 1;
    if (!isDssPdfA1) {
        const mergedCatalog = mergePadesExtension(doc, updatedCatalog, 'DSS');
        if (mergedCatalog !== updatedCatalog) {
            updatedCatalog = mergedCatalog;
            catalogChanged = true;
        }
    }
    if (catalogChanged) {
        newObjects.push({
            objNum: doc.rootRef.objNum,
            content: Buffer.from(updatedCatalog, 'latin1'),
        });
    }

    return appendIncrementalUpdate(doc, newObjects, allocateObjNum);
}

export function isPdf20Document(doc: ParsedPdfDocument, catalogBody = getObjectBody(doc, doc.rootRef.objNum)): boolean {
    const head = doc.pdf.subarray(0, 9).toString('latin1');
    if (/^%PDF-2\.\d[\r\n]/.test(head)) return true;
    const catVersion = catalogBody && resolveValue(doc, extractDictEntry(catalogBody, 'Version'))?.trim();
    return Boolean(catVersion && /^\/2\.\d$/.test(decodePdfName(catVersion)));
}

function extensionDictionary(doc: ParsedPdfDocument, parent: string, key: string): string | undefined {
    const raw = extractDictEntry(parent, key);
    if (raw === undefined) return undefined;
    const dict = resolveValue(doc, raw)?.trim();
    if (dict && isPdfNull(dict)) return undefined;
    if (!dict || findDictStart(dict) < 0 || hasDuplicateDictKeys(dict)) {
        throw new PadesError(`Invalid PDF /${key} dictionary`, { code: 'INVALID_PDF' });
    }
    return dict;
}

function mergePadesExtension(doc: ParsedPdfDocument, catalogBody: string, feature: 'Sig' | 'DSS' | 'DocTimeStamp'): string {
    if (isPdf20Document(doc, catalogBody)) {
        return catalogBody;
    }
    // EN 319 142-1 §5.6.1: ADBE 8 covers both validation data and CAdES without duplicate ESIC keys.
    const extensions = extensionDictionary(doc, catalogBody, 'Extensions') ?? '<< >>';
    const key = feature === 'Sig' ? 'ESIC' : 'ADBE';
    const level = feature === 'Sig' ? 2 : 8;
    const existing = extensionDictionary(doc, extensions, key);
    if (existing) {
        const base = resolveValue(doc, extractDictEntry(existing, 'BaseVersion'));
        const value = resolveValue(doc, extractDictEntry(existing, 'ExtensionLevel'));
        if (!base || decodePdfName(base) !== '/1.7' || !value || !/^\+?\d+$/.test(value)) {
            throw new PadesError(`Invalid or incompatible /${key} extension`, { code: 'INVALID_PDF' });
        }
        if (Number(value) >= level) return catalogBody;
    }
    const entry = setDictEntry(existing ?? '<< /BaseVersion /1.7 >>', 'ExtensionLevel', String(level));
    return setDictEntry(catalogBody, 'Extensions', setDictEntry(extensions, key, entry));
}

/**
 * Updates the second element of trailer `/ID [id1 id2]` on incremental updates per ISO 32000-1 §14.4.
 */
function updateTrailerId(existingIdEntry: string | undefined, seedOffset: number): string | undefined {
    if (!existingIdEntry) return undefined;
    const firstMatch = /(<[0-9A-Fa-f\s]+>|\((?:\\.|[^\\)])*\))/.exec(existingIdEntry);
    if (!firstMatch) return existingIdEntry;
    const id1 = firstMatch[1]!;
    const id2Hex = createHash('sha256')
        .update(id1)
        .update(String(seedOffset))
        .digest('hex')
        .slice(0, 32)
        .toUpperCase();
    return `[${id1} <${id2Hex}>]`;
}

/**
 * Low-level incremental update serializer.
 * Preserves the original PDF bytes untouched and emits either a classic xref table
 * or a PDF 1.5+ xref stream matching the original document's xref format (ISO 32000-1 §7.5.8).
 */
function appendIncrementalUpdate(
    doc: ParsedPdfDocument,
    objects: PdfIndirectObject[],
    allocateObjNum: () => number,
): Buffer {
    const chunks: Buffer[] = [doc.pdf];
    let currentOffset = doc.pdf.length;

    // Ensure newline separation after previous %%EOF
    if (doc.pdf.length > 0 && doc.pdf[doc.pdf.length - 1] !== 0x0a) {
        const nl = Buffer.from('\n', 'ascii');
        chunks.push(nl);
        currentOffset += nl.length;
    }

    const offsets = new Map<number, { offset: number; genNum: number }>();
    let highestObjNum = doc.maxObjNum;

    for (const obj of objects) {
        const existing = doc.xref.get(obj.objNum);
        const genNum = existing?.type === 'offset' ? existing.genNum : 0;
        offsets.set(obj.objNum, { offset: currentOffset, genNum });
        if (obj.objNum > highestObjNum) highestObjNum = obj.objNum;

        const header = Buffer.from(`${obj.objNum} ${genNum} obj\n`, 'latin1');
        const footer = Buffer.from('\nendobj\n', 'latin1');
        chunks.push(header, obj.content, footer);
        currentOffset += header.length + obj.content.length + footer.length;
    }

    const sortedObjNums = [...offsets.keys()].sort((a, b) => a - b);

    if (!doc.usesXrefStream) {
        // Classic XRef Table
        const xrefOffset = currentOffset;
        const xrefLines: string[] = ['xref'];

        // Group contiguous object numbers into subsections
        let i = 0;
        while (i < sortedObjNums.length) {
            const start = sortedObjNums[i]!;
            let count = 1;
            while (i + count < sortedObjNums.length && sortedObjNums[i + count] === start + count) {
                count++;
            }
            xrefLines.push(`${start} ${count}`);
            for (let j = 0; j < count; j++) {
                const entry = offsets.get(start + j)!;
                xrefLines.push(
                    `${String(entry.offset).padStart(10, '0')} ${String(entry.genNum).padStart(5, '0')} n `,
                );
            }
            i += count;
        }

        const newSize = highestObjNum + 1;
        const trailerEntries: string[] = [
            `/Size ${newSize}`,
            `/Root ${doc.rootRef.objNum} ${doc.rootRef.genNum} R`,
            `/Prev ${doc.lastStartXref}`,
        ];
        if (doc.infoRef) {
            trailerEntries.push(`/Info ${doc.infoRef.objNum} ${doc.infoRef.genNum} R`);
        }
        const updatedId = updateTrailerId(doc.idEntry, xrefOffset);
        if (updatedId) {
            trailerEntries.push(`/ID ${updatedId}`);
        }

        const trailerBlock =
            xrefLines.join('\n') +
            `\ntrailer\n<<\n${trailerEntries.join('\n')}\n>>\nstartxref\n${xrefOffset}\n%%EOF\n`;
        chunks.push(Buffer.from(trailerBlock, 'latin1'));
        return Buffer.concat(chunks);
    }

    // PDF 1.5+ Cross-Reference Stream
    const xrefStreamObjNum = allocateObjNum();
    const xrefStreamOffset = currentOffset;
    offsets.set(xrefStreamObjNum, { offset: xrefStreamOffset, genNum: 0 });
    if (xrefStreamObjNum > highestObjNum) highestObjNum = xrefStreamObjNum;

    const allXrefObjNums = [...offsets.keys()].sort((a, b) => a - b);
    const indexArray: number[] = [];
    const entryBuffers: Buffer[] = [];

    // Use 4-byte offsets normally, or 8-byte offsets if document exceeds 4 GiB
    const offsetWidth = xrefStreamOffset > 0xffffffff ? 8 : 4;
    const rowSize = 1 + offsetWidth + 2;

    let idx = 0;
    while (idx < allXrefObjNums.length) {
        const start = allXrefObjNums[idx]!;
        let count = 1;
        while (idx + count < allXrefObjNums.length && allXrefObjNums[idx + count] === start + count) {
            count++;
        }
        indexArray.push(start, count);
        for (let j = 0; j < count; j++) {
            const entry = offsets.get(start + j)!;
            const row = Buffer.alloc(rowSize);
            row[0] = 1; // type 1 = uncompressed object at byte offset
            if (offsetWidth === 8) {
                row.writeBigUInt64BE(BigInt(entry.offset), 1);
            } else {
                row.writeUInt32BE(entry.offset, 1);
            }
            row.writeUInt16BE(entry.genNum, 1 + offsetWidth);
            entryBuffers.push(row);
        }
        idx += count;
    }

    const rawXrefStream = Buffer.concat(entryBuffers);
    const newSize = highestObjNum + 1;

    const dictEntries: string[] = [
        '/Type /XRef',
        `/Size ${newSize}`,
        `/W [1 ${offsetWidth} 2]`,
        `/Index [${indexArray.join(' ')}]`,
        `/Root ${doc.rootRef.objNum} ${doc.rootRef.genNum} R`,
        `/Prev ${doc.lastStartXref}`,
        `/Length ${rawXrefStream.length}`,
    ];
    if (doc.infoRef) {
        dictEntries.push(`/Info ${doc.infoRef.objNum} ${doc.infoRef.genNum} R`);
    }
    const updatedXrefId = updateTrailerId(doc.idEntry, xrefStreamOffset);
    if (updatedXrefId) {
        dictEntries.push(`/ID ${updatedXrefId}`);
    }

    const xrefObjHeader = Buffer.from(
        `${xrefStreamObjNum} 0 obj\n<<\n${dictEntries.join('\n')}\n>>\nstream\n`,
        'latin1',
    );
    const xrefObjFooter = Buffer.from(
        `\nendstream\nendobj\nstartxref\n${xrefStreamOffset}\n%%EOF\n`,
        'latin1',
    );
    chunks.push(xrefObjHeader, rawXrefStream, xrefObjFooter);
    return Buffer.concat(chunks);
}
