import { inflateSync } from 'node:zlib';

export interface PdfRef {
    objNum: number;
    genNum: number;
}

export type XrefEntry =
    | { type: 'free' }
    | { type: 'offset'; offset: number; genNum: number }
    | { type: 'compressed'; objStmNum: number; indexInStm: number };

export interface ParsedPdfDocument {
    pdf: Buffer;
    xref: Map<number, XrefEntry>;
    lastStartXref: number;
    usesXrefStream: boolean;
    maxObjNum: number;
    rootRef: PdfRef;
    trailerDict: string;
    infoRef?: PdfRef;
    idEntry?: string;
}

export interface ExtractedPdfSignature {
    fieldName: string;
    sigObjNum: number;
    type: string;
    subFilter: string;
    byteRange: [number, number, number, number];
    contentsDer: Buffer;
    contentsHexRaw: string;
    reason?: string;
    location?: string;
    contactInfo?: string;
    name?: string;
    signingDate?: string;
    /** Extracted DocMDP /P permission level (1, 2, or 3) if this is a certification signature */
    docMdpPermission?: 1 | 2 | 3;
}

export interface ExtractedDssInfo {
    dssRef?: PdfRef;
    certsRefs: PdfRef[];
    ocspsRefs: PdfRef[];
    crlsRefs: PdfRef[];
    vriKeys: string[];
    vriDictRaw?: string;
}

export interface ExtractedDssStreams {
    certs: Buffer[];
    ocsps: Buffer[];
    crls: Buffer[];
}

/**
 * Parses a PDF document's cross-reference structure (both classic xref tables and
 * PDF 1.5+ cross-reference streams) including incremental update chains via /Prev.
 */
export function parsePdfDocument(pdf: Buffer): ParsedPdfDocument {
    const startXref = findLastStartXref(pdf);
    const xref = new Map<number, XrefEntry>();

    let usesXrefStream = false;
    let firstTrailerDict = '';
    let maxObjNum = 0;

    const visited = new Set<number>();
    let currentXrefOffset: number | undefined = startXref;
    let isFirst = true;

    while (currentXrefOffset !== undefined && !visited.has(currentXrefOffset)) {
        visited.add(currentXrefOffset);
        const section = parseXrefSection(pdf, currentXrefOffset);
        if (isFirst) {
            usesXrefStream = section.isStream;
            firstTrailerDict = section.trailerDict;
            isFirst = false;
        }
        // Older revisions must NOT overwrite newer entries
        for (const [objNum, entry] of section.entries) {
            if (!xref.has(objNum)) {
                xref.set(objNum, entry);
            }
            if (objNum > maxObjNum) {
                maxObjNum = objNum;
            }
        }
        const sizeStr = extractDictEntry(section.trailerDict, 'Size');
        if (sizeStr) {
            const size = parseInt(sizeStr.trim(), 10);
            if (!Number.isNaN(size) && size - 1 > maxObjNum) {
                maxObjNum = size - 1;
            }
        }
        // Also follow hybrid /XRefStm if present
        const xrefStmStr = extractDictEntry(section.trailerDict, 'XRefStm');
        if (xrefStmStr) {
            const stmOffset = parseInt(xrefStmStr.trim(), 10);
            if (!Number.isNaN(stmOffset) && !visited.has(stmOffset)) {
                visited.add(stmOffset);
                const stmSection = parseXrefSection(pdf, stmOffset);
                for (const [objNum, entry] of stmSection.entries) {
                    if (!xref.has(objNum)) {
                        xref.set(objNum, entry);
                    }
                    if (objNum > maxObjNum) maxObjNum = objNum;
                }
            }
        }
        const prevStr = extractDictEntry(section.trailerDict, 'Prev');
        currentXrefOffset = prevStr ? parseInt(prevStr.trim(), 10) : undefined;
        if (currentXrefOffset !== undefined && Number.isNaN(currentXrefOffset)) {
            currentXrefOffset = undefined;
        }
    }

    const rootStr = extractDictEntry(firstTrailerDict, 'Root');
    const rootRef = rootStr ? parseRef(rootStr) : undefined;
    if (!rootRef) {
        throw new Error('Invalid PDF: missing /Root in trailer');
    }

    const infoStr = extractDictEntry(firstTrailerDict, 'Info');
    const infoRef = infoStr ? parseRef(infoStr) : undefined;
    const idEntry = extractDictEntry(firstTrailerDict, 'ID');

    return {
        pdf,
        xref,
        lastStartXref: startXref,
        usesXrefStream,
        maxObjNum,
        rootRef,
        trailerDict: firstTrailerDict,
        infoRef,
        idEntry,
    };
}

function findLastStartXref(pdf: Buffer): number {
    const marker = Buffer.from('startxref', 'ascii');
    const idx = pdf.lastIndexOf(marker);
    if (idx === -1) {
        throw new Error('Invalid PDF: startxref not found');
    }
    const tail = pdf.subarray(idx + marker.length, Math.min(pdf.length, idx + 64)).toString('latin1');
    const match = /^\s*(\d+)/.exec(tail);
    if (!match) {
        throw new Error('Invalid PDF: malformed startxref offset');
    }
    return parseInt(match[1]!, 10);
}

function parseXrefSection(
    pdf: Buffer,
    offset: number,
): { isStream: boolean; entries: Map<number, XrefEntry>; trailerDict: string } {
    let pos = offset;
    while (pos < pdf.length && (pdf[pos] === 0x20 || pdf[pos] === 0x09 || pdf[pos] === 0x0a || pdf[pos] === 0x0d)) {
        pos++;
    }
    const head = pdf.subarray(pos, Math.min(pdf.length, pos + 16)).toString('latin1');
    if (head.startsWith('xref')) {
        return parseClassicXrefTable(pdf, pos);
    }
    return parseXrefStream(pdf, pos);
}

function parseClassicXrefTable(
    pdf: Buffer,
    offset: number,
): { isStream: boolean; entries: Map<number, XrefEntry>; trailerDict: string } {
    const entries = new Map<number, XrefEntry>();
    const trailerMarker = Buffer.from('trailer', 'ascii');
    const trailerIdx = pdf.indexOf(trailerMarker, offset);
    if (trailerIdx === -1) {
        throw new Error('Invalid PDF: trailer not found after xref table');
    }

    const tableText = pdf.subarray(offset + 4, trailerIdx).toString('latin1');
    const lines = tableText.split(/\r?\n|\r/).map((l) => l.trim()).filter((l) => l.length > 0);

    let lineIdx = 0;
    while (lineIdx < lines.length) {
        const headerMatch = /^(\d+)\s+(\d+)$/.exec(lines[lineIdx]!);
        if (!headerMatch) {
            lineIdx++;
            continue;
        }
        const startObj = parseInt(headerMatch[1]!, 10);
        const count = parseInt(headerMatch[2]!, 10);
        lineIdx++;
        for (let i = 0; i < count && lineIdx < lines.length; i++, lineIdx++) {
            const entryMatch = /^(\d{10})\s+(\d{5})\s+([nf])$/.exec(lines[lineIdx]!);
            if (!entryMatch) continue;
            const objNum = startObj + i;
            if (entryMatch[3] === 'n') {
                entries.set(objNum, {
                    type: 'offset',
                    offset: parseInt(entryMatch[1]!, 10),
                    genNum: parseInt(entryMatch[2]!, 10),
                });
            } else {
                entries.set(objNum, { type: 'free' });
            }
        }
    }

    const afterTrailer = pdf.subarray(trailerIdx + trailerMarker.length).toString('latin1');
    const dictStart = afterTrailer.indexOf('<<');
    if (dictStart === -1) {
        throw new Error('Invalid PDF: missing trailer dictionary');
    }
    const trailerDict = readBalancedDict(afterTrailer, dictStart);
    return { isStream: false, entries, trailerDict };
}

function parseXrefStream(
    pdf: Buffer,
    offset: number,
): { isStream: boolean; entries: Map<number, XrefEntry>; trailerDict: string } {
    const { dictStr, streamData } = readIndirectStreamObject(pdf, offset);
    const decoded = decodeStreamData(dictStr, streamData);

    const wStr = extractDictEntry(dictStr, 'W');
    if (!wStr) {
        throw new Error('Invalid XRef stream: missing /W');
    }
    const wNums = parseNumberArray(wStr);
    if (wNums.length !== 3) {
        throw new Error(`Invalid XRef stream /W: ${wStr}`);
    }
    const [w0, w1, w2] = wNums as [number, number, number];
    const rowSize = w0 + w1 + w2;

    const sizeStr = extractDictEntry(dictStr, 'Size');
    const size = sizeStr ? parseInt(sizeStr.trim(), 10) : 0;

    const indexStr = extractDictEntry(dictStr, 'Index');
    const indexPairs = indexStr ? parseNumberArray(indexStr) : [0, size];

    const entries = new Map<number, XrefEntry>();
    let cursor = 0;
    for (let p = 0; p + 1 < indexPairs.length; p += 2) {
        const firstObj = indexPairs[p]!;
        const count = indexPairs[p + 1]!;
        for (let i = 0; i < count; i++) {
            if (cursor + rowSize > decoded.length) break;
            const fieldType = w0 === 0 ? 1 : readUIntBE(decoded, cursor, w0);
            const field2 = w1 === 0 ? 0 : readUIntBE(decoded, cursor + w0, w1);
            const field3 = w2 === 0 ? 0 : readUIntBE(decoded, cursor + w0 + w1, w2);
            cursor += rowSize;

            const objNum = firstObj + i;
            if (fieldType === 0) {
                entries.set(objNum, { type: 'free' });
            } else if (fieldType === 1) {
                entries.set(objNum, { type: 'offset', offset: field2, genNum: field3 });
            } else if (fieldType === 2) {
                entries.set(objNum, { type: 'compressed', objStmNum: field2, indexInStm: field3 });
            }
        }
    }

    return { isStream: true, entries, trailerDict: dictStr };
}

function readUIntBE(buf: Buffer, offset: number, width: number): number {
    let val = 0;
    for (let i = 0; i < width; i++) {
        val = val * 256 + buf[offset + i]!;
    }
    return val;
}

function decodeStreamData(dictStr: string, rawStream: Buffer): Buffer {
    const filter = extractDictEntry(dictStr, 'Filter');
    let data = rawStream;
    if (filter && filter.includes('FlateDecode')) {
        data = inflateSync(rawStream);
    }

    const decodeParms = extractDictEntry(dictStr, 'DecodeParms');
    if (decodeParms) {
        const predStr = extractDictEntry(decodeParms, 'Predictor');
        const predictor = predStr ? parseInt(predStr.trim(), 10) : 1;
        if (predictor >= 10 && predictor <= 15) {
            const colsStr = extractDictEntry(decodeParms, 'Columns');
            const columns = colsStr ? parseInt(colsStr.trim(), 10) : 1;
            data = applyPngUnfilter(data, columns);
        }
    }
    return data;
}

export function applyPngUnfilter(data: Buffer, rowBytes: number, bpp = 1): Buffer {
    const stride = rowBytes + 1;
    const rows = Math.floor(data.length / stride);
    const out = Buffer.alloc(rows * rowBytes);

    for (let r = 0; r < rows; r++) {
        const filterType = data[r * stride]!;
        const inRow = r * stride + 1;
        const outRow = r * rowBytes;

        for (let c = 0; c < rowBytes; c++) {
            const raw = data[inRow + c]!;
            const a = c >= bpp ? out[outRow + c - bpp]! : 0;
            const b = r > 0 ? out[outRow - rowBytes + c]! : 0;
            const d = r > 0 && c >= bpp ? out[outRow - rowBytes + c - bpp]! : 0;

            let val: number;
            switch (filterType) {
                case 0:
                    val = raw;
                    break;
                case 1:
                    val = (raw + a) & 0xff;
                    break;
                case 2:
                    val = (raw + b) & 0xff;
                    break;
                case 3:
                    val = (raw + Math.floor((a + b) / 2)) & 0xff;
                    break;
                case 4:
                    val = (raw + paethPredictor(a, b, d)) & 0xff;
                    break;
                default:
                    val = raw;
            }
            out[outRow + c] = val;
        }
    }
    return out;
}

function paethPredictor(a: number, b: number, c: number): number {
    const p = a + b - c;
    const pa = Math.abs(p - a);
    const pb = Math.abs(p - b);
    const pc = Math.abs(p - c);
    if (pa <= pb && pa <= pc) return a;
    if (pb <= pc) return b;
    return c;
}

function readIndirectStreamObject(
    pdf: Buffer,
    offset: number,
): { dictStr: string; streamData: Buffer } {
    const headerSlice = pdf.subarray(offset, Math.min(pdf.length, offset + 4096)).toString('latin1');
    const objIdx = headerSlice.indexOf('obj');
    if (objIdx === -1) {
        throw new Error(`Expected indirect object at offset ${offset}`);
    }
    const dictStart = headerSlice.indexOf('<<', objIdx);
    if (dictStart === -1) {
        throw new Error(`Expected dictionary in stream object at offset ${offset}`);
    }
    const dictStr = readBalancedDict(headerSlice, dictStart);
    const afterDictPos = offset + dictStart + dictStr.length;

    const streamMarker = Buffer.from('stream', 'ascii');
    const streamIdx = pdf.indexOf(streamMarker, afterDictPos);
    if (streamIdx === -1) {
        throw new Error(`Expected stream keyword at offset ${offset}`);
    }
    let dataStart = streamIdx + streamMarker.length;
    if (pdf[dataStart] === 0x0d && pdf[dataStart + 1] === 0x0a) {
        dataStart += 2;
    } else if (pdf[dataStart] === 0x0a || pdf[dataStart] === 0x0d) {
        dataStart += 1;
    }

    const lengthStr = extractDictEntry(dictStr, 'Length');
    let streamLen: number | undefined;
    if (lengthStr && /^\s*\d+\s*$/.test(lengthStr)) {
        streamLen = parseInt(lengthStr.trim(), 10);
    }

    let dataEnd: number;
    if (streamLen !== undefined) {
        dataEnd = dataStart + streamLen;
    } else {
        const endstreamIdx = pdf.indexOf(Buffer.from('endstream', 'ascii'), dataStart);
        if (endstreamIdx === -1) {
            throw new Error(`Missing endstream at offset ${offset}`);
        }
        dataEnd = endstreamIdx;
        while (dataEnd > dataStart && (pdf[dataEnd - 1] === 0x0a || pdf[dataEnd - 1] === 0x0d)) {
            dataEnd--;
        }
    }

    return { dictStr, streamData: pdf.subarray(dataStart, dataEnd) };
}

const objStmCache = new WeakMap<Buffer, Map<number, Map<number, string>>>();

/**
 * Resolves and returns the raw text body (between `obj` and `endobj`) of an indirect PDF object.
 * Supports both regular objects and compressed objects inside /ObjStm streams.
 */
export function getObjectBody(doc: ParsedPdfDocument, objNum: number): string | undefined {
    const entry = doc.xref.get(objNum);
    if (!entry || entry.type === 'free') return undefined;

    if (entry.type === 'offset') {
        const start = entry.offset;
        const objMarker = Buffer.from('obj', 'ascii');
        const objPos = doc.pdf.indexOf(objMarker, start);
        if (objPos === -1) return undefined;
        const bodyStart = objPos + objMarker.length;
        const endObjPos = doc.pdf.indexOf(Buffer.from('endobj', 'ascii'), bodyStart);
        if (endObjPos === -1) return undefined;
        return doc.pdf.subarray(bodyStart, endObjPos).toString('latin1').trim();
    }

    // Compressed object inside /ObjStm
    let docCache = objStmCache.get(doc.pdf);
    if (!docCache) {
        docCache = new Map();
        objStmCache.set(doc.pdf, docCache);
    }
    let stmObjects = docCache.get(entry.objStmNum);
    if (!stmObjects) {
        stmObjects = parseObjectStream(doc, entry.objStmNum);
        docCache.set(entry.objStmNum, stmObjects);
    }
    return stmObjects.get(objNum);
}

function parseObjectStream(doc: ParsedPdfDocument, objStmNum: number): Map<number, string> {
    const result = new Map<number, string>();
    const entry = doc.xref.get(objStmNum);
    if (!entry || entry.type !== 'offset') return result;

    const { dictStr, streamData } = readIndirectStreamObject(doc.pdf, entry.offset);
    const decoded = decodeStreamData(dictStr, streamData).toString('latin1');
    const nStr = extractDictEntry(dictStr, 'N');
    const firstStr = extractDictEntry(dictStr, 'First');
    if (!nStr || !firstStr) return result;

    const n = parseInt(nStr.trim(), 10);
    const first = parseInt(firstStr.trim(), 10);
    const headerNums = decoded
        .slice(0, first)
        .trim()
        .split(/\s+/)
        .map((s) => parseInt(s, 10));

    const offsets: Array<{ objNum: number; relOffset: number }> = [];
    for (let i = 0; i < n && i * 2 + 1 < headerNums.length; i++) {
        offsets.push({
            objNum: headerNums[i * 2]!,
            relOffset: headerNums[i * 2 + 1]!,
        });
    }

    for (let i = 0; i < offsets.length; i++) {
        const cur = offsets[i]!;
        const start = first + cur.relOffset;
        const end = i + 1 < offsets.length ? first + offsets[i + 1]!.relOffset : decoded.length;
        result.set(cur.objNum, decoded.slice(start, end).trim());
    }
    return result;
}

/**
 * Resolves a value that may either be an inline dictionary/array or an indirect reference `N G R`.
 */
export function resolveValue(doc: ParsedPdfDocument, value: string | undefined): string | undefined {
    if (!value) return undefined;
    const ref = parseRef(value);
    if (ref) {
        return getObjectBody(doc, ref.objNum);
    }
    return value.trim();
}

/**
 * Collects all page object references in document order by traversing Catalog -> /Pages -> /Kids.
 */
export function collectPageRefs(doc: ParsedPdfDocument): PdfRef[] {
    const catalogBody = getObjectBody(doc, doc.rootRef.objNum);
    if (!catalogBody) throw new Error('Could not resolve PDF Catalog');
    const pagesVal = extractDictEntry(catalogBody, 'Pages');
    const pagesRef = pagesVal ? parseRef(pagesVal) : undefined;
    if (!pagesRef) throw new Error('PDF Catalog is missing /Pages');

    const pages: PdfRef[] = [];
    const visit = (ref: PdfRef): void => {
        const body = getObjectBody(doc, ref.objNum);
        if (!body) return;
        const typeVal = extractDictEntry(body, 'Type')?.trim();
        if (typeVal === '/Page') {
            pages.push(ref);
            return;
        }
        const kidsVal = resolveValue(doc, extractDictEntry(body, 'Kids'));
        if (!kidsVal) return;
        for (const kidRef of parseRefArray(kidsVal)) {
            visit(kidRef);
        }
    };
    visit(pagesRef);
    return pages;
}

/**
 * Resolves the dimensions (in PDF points) of a page by inspecting /CropBox or /MediaBox,
 * walking up /Parent nodes when inherited (ISO 32000-1 §7.7.3.4).
 */
export function getPageDimensions(
    doc: ParsedPdfDocument,
    pageRef: PdfRef,
): { width: number; height: number; originX: number; originY: number } {
    let currentRef: PdfRef | undefined = pageRef;
    const visited = new Set<number>();

    while (currentRef && !visited.has(currentRef.objNum)) {
        visited.add(currentRef.objNum);
        const body = getObjectBody(doc, currentRef.objNum);
        if (!body) break;

        const boxStr =
            resolveValue(doc, extractDictEntry(body, 'CropBox')) ??
            resolveValue(doc, extractDictEntry(body, 'MediaBox'));
        if (boxStr) {
            const nums = parseNumberArray(boxStr);
            if (nums.length >= 4) {
                const [llx, lly, urx, ury] = nums as [number, number, number, number];
                return {
                    originX: llx,
                    originY: lly,
                    width: Math.abs(urx - llx),
                    height: Math.abs(ury - lly),
                };
            }
        }

        const parentVal = extractDictEntry(body, 'Parent');
        currentRef = parentVal ? parseRef(parentVal) : undefined;
    }

    return { originX: 0, originY: 0, width: 595, height: 842 };
}

/**
 * Extracts all existing signature dictionaries (/Sig and /DocTimeStamp) from /AcroForm /Fields.
 */
export function extractExistingSignatures(doc: ParsedPdfDocument): ExtractedPdfSignature[] {
    const catalogBody = getObjectBody(doc, doc.rootRef.objNum);
    if (!catalogBody) return [];

    const acroFormRaw = resolveValue(doc, extractDictEntry(catalogBody, 'AcroForm'));
    if (!acroFormRaw) return [];

    const fieldsRaw = resolveValue(doc, extractDictEntry(acroFormRaw, 'Fields'));
    if (!fieldsRaw) return [];

    const signatures: ExtractedPdfSignature[] = [];
    const seenSigObjs = new Set<number>();

    const inspectField = (fieldRef: PdfRef, parentName = ''): void => {
        const body = getObjectBody(doc, fieldRef.objNum);
        if (!body) return;

        const tRaw = extractDictEntry(body, 'T');
        const localName = tRaw ? decodePdfString(tRaw) : '';
        const fullName = parentName && localName ? `${parentName}.${localName}` : localName || parentName;

        const ft = extractDictEntry(body, 'FT')?.trim();
        const vVal = extractDictEntry(body, 'V');
        if (vVal && (ft === '/Sig' || !ft)) {
            const vRef = parseRef(vVal);
            const sigObjNum = vRef ? vRef.objNum : fieldRef.objNum;
            const sigBody = vRef ? getObjectBody(doc, vRef.objNum) : vVal;
            if (sigBody && !seenSigObjs.has(sigObjNum)) {
                const byteRangeStr = extractDictEntry(sigBody, 'ByteRange');
                const contentsStr = extractDictEntry(sigBody, 'Contents');
                if (byteRangeStr && contentsStr) {
                    const br = parseNumberArray(byteRangeStr);
                    if (br.length === 4) {
                        seenSigObjs.add(sigObjNum);
                        const hexRaw = contentsStr.trim().replace(/^</, '').replace(/>$/, '').replace(/\s+/g, '');
                        const trimmedDer = trimDerPadding(Buffer.from(hexRaw, 'hex'));
                        const subFilter = (extractDictEntry(sigBody, 'SubFilter') ?? '').trim().replace(/^\//, '');
                        const type = (extractDictEntry(sigBody, 'Type') ?? '/Sig').trim().replace(/^\//, '');

                        let docMdpPermission: 1 | 2 | 3 | undefined;
                        const refArrStr = extractDictEntry(sigBody, 'Reference');
                        if (refArrStr && refArrStr.includes('/DocMDP')) {
                            const pMatch = /\/P\s+([123])\b/.exec(refArrStr);
                            if (pMatch) {
                                docMdpPermission = Number(pMatch[1]) as 1 | 2 | 3;
                            }
                        }

                        signatures.push({
                            fieldName: fullName || `Signature_${sigObjNum}`,
                            sigObjNum,
                            type,
                            subFilter,
                            byteRange: br as [number, number, number, number],
                            contentsDer: trimmedDer,
                            contentsHexRaw: hexRaw,
                            reason: optDecodePdfString(extractDictEntry(sigBody, 'Reason')),
                            location: optDecodePdfString(extractDictEntry(sigBody, 'Location')),
                            contactInfo: optDecodePdfString(extractDictEntry(sigBody, 'ContactInfo')),
                            name: optDecodePdfString(extractDictEntry(sigBody, 'Name')),
                            signingDate: optDecodePdfString(extractDictEntry(sigBody, 'M')),
                            docMdpPermission,
                        });
                    }
                }
            }
        }

        const kidsVal = resolveValue(doc, extractDictEntry(body, 'Kids'));
        if (kidsVal) {
            for (const kidRef of parseRefArray(kidsVal)) {
                inspectField(kidRef, fullName);
            }
        }
    };

    for (const fieldRef of parseRefArray(fieldsRaw)) {
        inspectField(fieldRef);
    }

    // Sort signatures in chronological order by ByteRange end offset
    signatures.sort((a, b) => a.byteRange[2] + a.byteRange[3] - (b.byteRange[2] + b.byteRange[3]));
    return signatures;
}

/**
 * Extracts /DSS (Document Security Store) metadata from the PDF Catalog, if present.
 */
export function extractDssInfo(doc: ParsedPdfDocument): ExtractedDssInfo {
    const empty: ExtractedDssInfo = {
        certsRefs: [],
        ocspsRefs: [],
        crlsRefs: [],
        vriKeys: [],
    };
    const catalogBody = getObjectBody(doc, doc.rootRef.objNum);
    if (!catalogBody) return empty;

    const dssVal = extractDictEntry(catalogBody, 'DSS');
    if (!dssVal) return empty;

    const dssRef = parseRef(dssVal);
    const dssBody = dssRef ? getObjectBody(doc, dssRef.objNum) : dssVal;
    if (!dssBody) return empty;

    const certsRaw = resolveValue(doc, extractDictEntry(dssBody, 'Certs'));
    const ocspsRaw = resolveValue(doc, extractDictEntry(dssBody, 'OCSPs'));
    const crlsRaw = resolveValue(doc, extractDictEntry(dssBody, 'CRLs'));
    const vriRaw = resolveValue(doc, extractDictEntry(dssBody, 'VRI'));

    const vriKeys: string[] = [];
    if (vriRaw) {
        const keyRegex = /\/([0-9A-Fa-f]{40})\b/g;
        let m: RegExpExecArray | null;
        while ((m = keyRegex.exec(vriRaw)) !== null) {
            vriKeys.push(m[1]!.toUpperCase());
        }
    }

    return {
        dssRef,
        certsRefs: certsRaw ? parseRefArray(certsRaw) : [],
        ocspsRefs: ocspsRaw ? parseRefArray(ocspsRaw) : [],
        crlsRefs: crlsRaw ? parseRefArray(crlsRaw) : [],
        vriKeys,
        vriDictRaw: vriRaw,
    };
}

/**
 * Reads and decodes the raw DER bytes of an indirect PDF stream object.
 */
export function getStreamBytes(doc: ParsedPdfDocument, objNum: number): Buffer | undefined {
    const entry = doc.xref.get(objNum);
    if (!entry || entry.type !== 'offset') return undefined;
    try {
        const { dictStr, streamData } = readIndirectStreamObject(doc.pdf, entry.offset);
        return decodeStreamData(dictStr, streamData);
    } catch {
        return undefined;
    }
}

/**
 * Extracts decoded DER streams for all certificates, OCSP responses, and CRLs in /DSS.
 */
export function extractDssStreams(doc: ParsedPdfDocument, dssInfo: ExtractedDssInfo): ExtractedDssStreams {
    const readAll = (refs: PdfRef[]): Buffer[] => {
        const out: Buffer[] = [];
        for (const r of refs) {
            const buf = getStreamBytes(doc, r.objNum);
            if (buf && buf.length > 0) out.push(buf);
        }
        return out;
    };
    return {
        certs: readAll(dssInfo.certsRefs),
        ocsps: readAll(dssInfo.ocspsRefs),
        crls: readAll(dssInfo.crlsRefs),
    };
}

/**
 * Strips trailing 0x00 padding bytes from a DER buffer by reading its ASN.1 header length.
 */
function trimDerPadding(buf: Buffer): Buffer {
    if (buf.length < 2 || buf[0] !== 0x30) return buf;
    const lenByte = buf[1]!;
    if ((lenByte & 0x80) === 0) {
        const total = 2 + lenByte;
        return total <= buf.length ? buf.subarray(0, total) : buf;
    }
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 4 || 2 + numOctets > buf.length) return buf;
    let contentLen = 0;
    for (let i = 0; i < numOctets; i++) {
        contentLen = contentLen * 256 + buf[2 + i]!;
    }
    const total = 2 + numOctets + contentLen;
    return total <= buf.length ? buf.subarray(0, total) : buf;
}

// --- PDF Dictionary / Value Helpers ---

export function readBalancedDict(text: string, startIndex: number): string {
    let depth = 0;
    let i = startIndex;
    while (i < text.length) {
        const ch = text[i]!;
        if (ch === '(') {
            i = skipPdfString(text, i);
            continue;
        }
        if (ch === '<' && text[i + 1] === '<') {
            depth++;
            i += 2;
            continue;
        }
        if (ch === '>' && text[i + 1] === '>') {
            depth--;
            i += 2;
            if (depth === 0) {
                return text.slice(startIndex, i);
            }
            continue;
        }
        i++;
    }
    return text.slice(startIndex);
}

function skipPdfString(text: string, start: number): number {
    let depth = 0;
    let i = start;
    while (i < text.length) {
        const ch = text[i]!;
        if (ch === '\\') {
            i += 2;
            continue;
        }
        if (ch === '(') depth++;
        else if (ch === ')') {
            depth--;
            if (depth === 0) return i + 1;
        }
        i++;
    }
    return text.length;
}

/**
 * Extracts a top-level entry value from a PDF dictionary string `<< ... >>`.
 */
export function extractDictEntry(dictText: string, key: string): string | undefined {
    const span = findDictEntrySpan(dictText, key);
    if (!span) return undefined;
    return dictText.slice(span.valStart, span.valEnd).trim();
}

/**
 * Sets or replaces a top-level entry in a PDF dictionary string `<< ... >>`.
 */
export function setDictEntry(dictText: string, key: string, value: string): string {
    const trimmed = dictText.trim();
    const start = trimmed.indexOf('<<');
    if (start === -1) {
        throw new Error('Expected PDF dictionary starting with <<');
    }
    const dict = readBalancedDict(trimmed, start);
    const span = findDictEntrySpan(dict, key);
    if (span) {
        return dict.slice(0, span.valStart) + ' ' + value + dict.slice(span.valEnd);
    }
    // Insert before closing >>
    return dict.slice(0, dict.length - 2).trimEnd() + `\n/${key} ${value}\n>>`;
}

function findDictEntrySpan(
    dictText: string,
    targetKey: string,
): { keyStart: number; valStart: number; valEnd: number } | undefined {
    const start = dictText.indexOf('<<');
    if (start === -1) return undefined;
    let i = start + 2;
    const len = dictText.length;

    while (i < len) {
        i = skipWhitespaceAndComments(dictText, i);
        if (i >= len) break;
        if (dictText[i] === '>' && dictText[i + 1] === '>') break;
        if (dictText[i] !== '/') {
            i++;
            continue;
        }

        const keyStart = i;
        i++; // skip '/'
        const nameStart = i;
        while (i < len && !isPdfDelimiter(dictText[i]!)) {
            i++;
        }
        const keyName = dictText.slice(nameStart, i);

        const valStart = skipWhitespaceAndComments(dictText, i);
        const valEnd = readPdfValueEnd(dictText, valStart);
        if (keyName === targetKey) {
            return { keyStart, valStart, valEnd };
        }
        i = valEnd;
    }
    return undefined;
}

function skipWhitespaceAndComments(text: string, pos: number): number {
    let i = pos;
    while (i < text.length) {
        const ch = text[i]!;
        if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f' || ch === '\0') {
            i++;
        } else if (ch === '%') {
            while (i < text.length && text[i] !== '\n' && text[i] !== '\r') i++;
        } else {
            break;
        }
    }
    return i;
}

function isPdfDelimiter(ch: string): boolean {
    return (
        ch === ' ' ||
        ch === '\t' ||
        ch === '\r' ||
        ch === '\n' ||
        ch === '\f' ||
        ch === '\0' ||
        ch === '(' ||
        ch === ')' ||
        ch === '<' ||
        ch === '>' ||
        ch === '[' ||
        ch === ']' ||
        ch === '{' ||
        ch === '}' ||
        ch === '/' ||
        ch === '%'
    );
}

function readPdfValueEnd(text: string, start: number): number {
    const ch = text[start];
    if (!ch) return start;

    if (ch === '<' && text[start + 1] === '<') {
        const dict = readBalancedDict(text, start);
        return start + dict.length;
    }
    if (ch === '<') {
        const close = text.indexOf('>', start + 1);
        return close === -1 ? text.length : close + 1;
    }
    if (ch === '(') {
        return skipPdfString(text, start);
    }
    if (ch === '[') {
        let depth = 0;
        let i = start;
        while (i < text.length) {
            if (text[i] === '(') {
                i = skipPdfString(text, i);
                continue;
            }
            if (text[i] === '[') depth++;
            else if (text[i] === ']') {
                depth--;
                if (depth === 0) return i + 1;
            }
            i++;
        }
        return text.length;
    }
    if (ch === '/') {
        let i = start + 1;
        while (i < text.length && !isPdfDelimiter(text[i]!)) i++;
        return i;
    }

    // Number, boolean, null, or indirect ref `N G R`
    let i = start;
    while (i < text.length && !isPdfDelimiter(text[i]!)) i++;
    const token1 = text.slice(start, i);
    if (/^\d+$/.test(token1)) {
        const p2 = skipWhitespaceAndComments(text, i);
        let j = p2;
        while (j < text.length && !isPdfDelimiter(text[j]!)) j++;
        const token2 = text.slice(p2, j);
        if (/^\d+$/.test(token2)) {
            const p3 = skipWhitespaceAndComments(text, j);
            if (text[p3] === 'R' && (p3 + 1 >= text.length || isPdfDelimiter(text[p3 + 1]!))) {
                return p3 + 1;
            }
        }
    }
    return i;
}

export function parseRef(value: string): PdfRef | undefined {
    const m = /^\s*(\d+)\s+(\d+)\s+R\s*$/.exec(value);
    if (!m) return undefined;
    return { objNum: parseInt(m[1]!, 10), genNum: parseInt(m[2]!, 10) };
}

export function parseRefArray(value: string): PdfRef[] {
    const refs: PdfRef[] = [];
    const regex = /(\d+)\s+(\d+)\s+R/g;
    let m: RegExpExecArray | null;
    while ((m = regex.exec(value)) !== null) {
        refs.push({ objNum: parseInt(m[1]!, 10), genNum: parseInt(m[2]!, 10) });
    }
    return refs;
}

export function parseNumberArray(value: string): number[] {
    const inner = value.trim().replace(/^\[/, '').replace(/\]$/, '');
    const nums: number[] = [];
    const regex = /-?\d+(?:\.\d+)?/g;
    let m: RegExpExecArray | null;
    while ((m = regex.exec(inner)) !== null) {
        nums.push(Number(m[0]));
    }
    return nums;
}

function optDecodePdfString(raw: string | undefined): string | undefined {
    return raw ? decodePdfString(raw) : undefined;
}

export function decodePdfString(raw: string): string {
    const s = raw.trim();
    if (s.startsWith('<') && s.endsWith('>')) {
        const hex = s.slice(1, -1).replace(/\s+/g, '');
        const buf = Buffer.from(hex, 'hex');
        if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
            // UTF-16BE with BOM
            const chars: number[] = [];
            for (let i = 2; i + 1 < buf.length; i += 2) {
                chars.push((buf[i]! << 8) | buf[i + 1]!);
            }
            return String.fromCharCode(...chars);
        }
        return buf.toString('latin1');
    }
    if (s.startsWith('(') && s.endsWith(')')) {
        return s
            .slice(1, -1)
            .replace(/\\([()\\])/g, '$1')
            .replace(/\\n/g, '\n')
            .replace(/\\r/g, '\r')
            .replace(/\\t/g, '\t');
    }
    return s;
}

export function encodePdfLiteralString(text: string): string {
    const escaped = text
        .replace(/\\/g, '\\\\')
        .replace(/\(/g, '\\(')
        .replace(/\)/g, '\\)')
        .replace(/\r/g, '\\r')
        .replace(/\n/g, '\\n');
    return `(${escaped})`;
}

export function formatPdfDate(date: Date): string {
    const pad = (n: number, w = 2) => String(n).padStart(w, '0');
    const str =
        `D:${pad(date.getUTCFullYear(), 4)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}` +
        `${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
    return `(${str})`;
}
