import type { ValidationDataBundle, VisibleSignatureOptions } from '../pades/types.js';
import {
    buildEmptyAppearance,
    buildVisibleSignatureAppearance,
    type PdfIndirectObject,
} from './appearance.js';
import {
    collectPageRefs,
    encodePdfLiteralString,
    extractDictEntry,
    extractDssInfo,
    formatPdfDate,
    getObjectBody,
    getPageDimensions,
    parsePdfDocument,
    parseRef,
    parseRefArray,
    setDictEntry,
    type ParsedPdfDocument,
    type PdfRef,
} from './parser.js';

const BYTERANGE_PLACEHOLDER = '[0 0000000000 0000000000 0000000000]';

export interface PrepareSignatureOptions {
    /** /Type value: 'Sig' for PAdES signature, 'DocTimeStamp' for B-LTA document timestamp */
    type: 'Sig' | 'DocTimeStamp';
    /** /SubFilter value: 'ETSI.CAdES.detached' or 'ETSI.RFC3161' */
    subFilter: 'ETSI.CAdES.detached' | 'ETSI.RFC3161';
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

    const newObjects: PdfIndirectObject[] = [];

    // Resolve visible signature coordinates into PDF bottom-left points
    let resolvedVisibleRect: [number, number, number, number] | undefined;
    if (options.visible) {
        const pageDims = getPageDimensions(doc, targetPageRef);
        let [x, y, w, h] = options.visible.rect;
        if (options.visible.units === 'percent') {
            x = x * pageDims.width;
            y = y * pageDims.height;
            w = w * pageDims.width;
            h = h * pageDims.height;
        }
        const pdfX = pageDims.originX + x;
        const pdfY =
            options.visible.origin === 'top-left'
                ? pageDims.originY + (pageDims.height - y - h)
                : pageDims.originY + y;
        resolvedVisibleRect = [
            Number(pdfX.toFixed(2)),
            Number(pdfY.toFixed(2)),
            Number(w.toFixed(2)),
            Number(h.toFixed(2)),
        ];
    }

    // 1. Appearance stream (/AP /N) — visible appearance or empty Form XObject (ISO 19005 PDF/A compliance)
    let appearanceObjNum: number;
    if (options.visible && resolvedVisibleRect) {
        const ap = buildVisibleSignatureAppearance(
            { ...options.visible, rect: resolvedVisibleRect },
            allocateObjNum,
            options.defaultVisibleTextLines ?? [],
            Boolean(options.pdfA),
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
    if (options.type === 'Sig') {
        if (options.signingDate) {
            sigEntries.push(`/M ${formatPdfDate(options.signingDate)}`);
        }
        if (options.reason) {
            sigEntries.push(`/Reason ${encodePdfLiteralString(options.reason)}`);
        }
        if (options.location) {
            sigEntries.push(`/Location ${encodePdfLiteralString(options.location)}`);
        }
        if (options.contactInfo) {
            sigEntries.push(`/ContactInfo ${encodePdfLiteralString(options.contactInfo)}`);
        }
        if (options.name) {
            sigEntries.push(`/Name ${encodePdfLiteralString(options.name)}`);
        }
        if (options.docMdpPermission !== undefined) {
            sigEntries.push(
                `/Reference [<< /Type /SigRef /TransformMethod /DocMDP ` +
                    `/TransformParams << /Type /TransformParams /P ${options.docMdpPermission} /V /1.2 >> ` +
                    `/Data ${doc.rootRef.objNum} ${doc.rootRef.genNum} R >>]`,
            );
        }
    }
    newObjects.push({
        objNum: sigObjNum,
        content: Buffer.from(`<<\n${sigEntries.join('\n')}\n>>`, 'latin1'),
    });

    // 3. Signature Field + Widget Annotation (merged field/widget per ISO 32000-1 §12.7.4.5)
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
        `/T ${encodePdfLiteralString(options.fieldName)}`,
        `/V ${sigObjNum} 0 R`,
        `/Rect ${rectStr}`,
        '/F 132', // Print (4) + Locked (128)
        `/P ${targetPageRef.objNum} ${targetPageRef.genNum} R`,
    ];
    if (appearanceObjNum !== undefined) {
        widgetEntries.push(`/AP << /N ${appearanceObjNum} 0 R >>`);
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
        if (options.type === 'DocTimeStamp') {
            updatedCatalogBody = setDictEntry(
                updatedCatalogBody,
                'Extensions',
                '<< /ADBE << /BaseVersion /1.7 /ExtensionLevel 8 >> >>',
            );
            catalogModified = true;
        }
        if (options.docMdpPermission !== undefined) {
            updatedCatalogBody = setDictEntry(
                updatedCatalogBody,
                'Perms',
                `<< /DocMDP ${sigObjNum} 0 R >>`,
            );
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
        if (options.type === 'DocTimeStamp') {
            updatedCatalogBody = setDictEntry(
                updatedCatalogBody,
                'Extensions',
                '<< /ADBE << /BaseVersion /1.7 /ExtensionLevel 8 >> >>',
            );
        }
        if (options.docMdpPermission !== undefined) {
            updatedCatalogBody = setDictEntry(
                updatedCatalogBody,
                'Perms',
                `<< /DocMDP ${sigObjNum} 0 R >>`,
            );
        }
        newObjects.push({
            objNum: doc.rootRef.objNum,
            content: Buffer.from(updatedCatalogBody, 'latin1'),
        });
    }

    // 6. Append incremental update with matching xref style (classic table vs xref stream)
    const fullBuffer = appendIncrementalUpdate(doc, newObjects, allocateObjNum);

    // 7. Locate the placeholder inside the newly appended tail and patch /ByteRange in-place
    const tailStart = originalPdf.length;
    const brPlaceholderBuf = Buffer.from(BYTERANGE_PLACEHOLDER, 'ascii');
    const brPos = fullBuffer.indexOf(brPlaceholderBuf, tailStart);
    if (brPos === -1) {
        throw new Error('Internal error: ByteRange placeholder not found in incremental update');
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
        throw new Error(
            `CMS signature (${cmsDer.length} bytes) exceeds reserved signatureLength (${prepared.signatureLength} bytes). ` +
                'Increase options.signatureLength.',
        );
    }
    const out = Buffer.from(prepared.buffer);
    const hex = cmsDer.toString('hex').toUpperCase().padEnd(prepared.contentsHexLength, '0');
    out.write(hex, prepared.contentsHexStart, 'ascii');
    return out;
}

export interface VriEntryInput {
    /** Uppercase SHA-1 hex of the signature's /Contents DER bytes */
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

    // Deduplicate new streams by hex content within this update
    const streamCache = new Map<string, number>();
    const getOrCreateStream = (data: Buffer): number => {
        const key = data.toString('hex');
        const existing = streamCache.get(key);
        if (existing !== undefined) return existing;
        const created = makeStreamObj(data);
        streamCache.set(key, created);
        return created;
    };

    const newCertRefs = bundle.certs.map((c) => `${getOrCreateStream(c)} 0 R`);
    const newOcspRefs = bundle.ocsps.map((o) => `${getOrCreateStream(o)} 0 R`);
    const newCrlRefs = bundle.crls.map((c) => `${getOrCreateStream(c)} 0 R`);

    const allCertRefs = [...existingDss.certsRefs.map((r) => `${r.objNum} ${r.genNum} R`), ...newCertRefs];
    const allOcspRefs = [...existingDss.ocspsRefs.map((r) => `${r.objNum} ${r.genNum} R`), ...newOcspRefs];
    const allCrlRefs = [...existingDss.crlsRefs.map((r) => `${r.objNum} ${r.genNum} R`), ...newCrlRefs];

    // Build /VRI entries
    let vriDictStr = existingDss.vriDictRaw ?? '<< >>';
    for (const vri of vriEntries) {
        const vriCerts = vri.certs.map((c) => `${getOrCreateStream(c)} 0 R`);
        const vriOcsps = vri.ocsps.map((o) => `${getOrCreateStream(o)} 0 R`);
        const vriCrls = vri.crls.map((c) => `${getOrCreateStream(c)} 0 R`);

        const vriFields: string[] = [];
        if (vriCerts.length > 0) vriFields.push(`/Cert [${vriCerts.join(' ')}]`);
        if (vriOcsps.length > 0) vriFields.push(`/OCSP [${vriOcsps.join(' ')}]`);
        if (vriCrls.length > 0) vriFields.push(`/CRL [${vriCrls.join(' ')}]`);

        const vriEntryObjNum = allocateObjNum();
        newObjects.push({
            objNum: vriEntryObjNum,
            content: Buffer.from(`<<\n${vriFields.join('\n')}\n>>`, 'latin1'),
        });
        vriDictStr = setDictEntry(vriDictStr, vri.vriKey.toUpperCase(), `${vriEntryObjNum} 0 R`);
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

    // Update Catalog to reference /DSS and declare ADBE ExtensionLevel 5 (ISO 32000-1 + PAdES LTV)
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
    if (!extractDictEntry(updatedCatalog, 'Extensions')) {
        updatedCatalog = setDictEntry(
            updatedCatalog,
            'Extensions',
            '<< /ADBE << /BaseVersion /1.7 /ExtensionLevel 5 >> >>',
        );
        catalogChanged = true;
    }
    if (catalogChanged) {
        newObjects.push({
            objNum: doc.rootRef.objNum,
            content: Buffer.from(updatedCatalog, 'latin1'),
        });
    }

    return appendIncrementalUpdate(doc, newObjects, allocateObjNum);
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

    const offsets = new Map<number, number>();
    let highestObjNum = doc.maxObjNum;

    for (const obj of objects) {
        offsets.set(obj.objNum, currentOffset);
        if (obj.objNum > highestObjNum) highestObjNum = obj.objNum;

        const header = Buffer.from(`${obj.objNum} 0 obj\n`, 'latin1');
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
                const off = offsets.get(start + j)!;
                xrefLines.push(`${String(off).padStart(10, '0')} 00000 n `);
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
        if (doc.idEntry) {
            trailerEntries.push(`/ID ${doc.idEntry}`);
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
    offsets.set(xrefStreamObjNum, xrefStreamOffset);
    if (xrefStreamObjNum > highestObjNum) highestObjNum = xrefStreamObjNum;

    const allXrefObjNums = [...offsets.keys()].sort((a, b) => a - b);
    const indexArray: number[] = [];
    const entryBuffers: Buffer[] = [];

    // Use /W [1 4 2] (type 1 byte, offset 4 bytes big-endian, gen 2 bytes)
    let idx = 0;
    while (idx < allXrefObjNums.length) {
        const start = allXrefObjNums[idx]!;
        let count = 1;
        while (idx + count < allXrefObjNums.length && allXrefObjNums[idx + count] === start + count) {
            count++;
        }
        indexArray.push(start, count);
        for (let j = 0; j < count; j++) {
            const off = offsets.get(start + j)!;
            const row = Buffer.alloc(7);
            row[0] = 1; // type 1 = uncompressed object at byte offset
            row.writeUInt32BE(off, 1);
            row.writeUInt16BE(0, 5);
            entryBuffers.push(row);
        }
        idx += count;
    }

    const rawXrefStream = Buffer.concat(entryBuffers);
    const newSize = highestObjNum + 1;

    const dictEntries: string[] = [
        '/Type /XRef',
        `/Size ${newSize}`,
        '/W [1 4 2]',
        `/Index [${indexArray.join(' ')}]`,
        `/Root ${doc.rootRef.objNum} ${doc.rootRef.genNum} R`,
        `/Prev ${doc.lastStartXref}`,
        `/Length ${rawXrefStream.length}`,
    ];
    if (doc.infoRef) {
        dictEntries.push(`/Info ${doc.infoRef.objNum} ${doc.infoRef.genNum} R`);
    }
    if (doc.idEntry) {
        dictEntries.push(`/ID ${doc.idEntry}`);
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
