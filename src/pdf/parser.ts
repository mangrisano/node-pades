import { inflateSync } from 'node:zlib';
import {
    decodePdfName,
    extractDictEntry,
    findDictEntrySpan,
    findDictStart,
    hasDuplicateDictKeys,
    parseDictEntries,
    parseNumberArray,
    parseRef,
    parseRefArray,
    readBalancedDict,
    setDictEntry,
    type PdfRef,
} from './dict.js';
import {
    applyPngUnfilter,
    decodePdfString,
    encodePdfLiteralString,
    encodePdfTextString,
    encodeWinAnsiPdfLiteralString,
    formatPdfDate,
} from './encoding.js';

export {
    applyPngUnfilter,
    decodePdfString,
    encodePdfLiteralString,
    encodePdfTextString,
    encodeWinAnsiPdfLiteralString,
    extractDictEntry,
    findDictEntrySpan,
    formatPdfDate,
    parseDictEntries,
    parseNumberArray,
    parseRef,
    parseRefArray,
    readBalancedDict,
    setDictEntry,
    type PdfRef,
};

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
    /** True if the PDF trailer declares an /Encrypt dictionary */
    isEncrypted: boolean;
    /** Byte offsets of all actual xref tables/streams visited in the startxref -> /Prev chain */
    xrefOffsets: Set<number>;
    /** Object numbers of actual XRef stream objects visited in the startxref -> /Prev chain */
    xrefStreamObjNums: Set<number>;
    /** Declared /Size of the latest trailer (minimum object number for new objects in subsequent revisions) */
    size: number;
    /** Cumulative decompressed byte counter across all streams in this document (zip-bomb protection) */
    inflatedBytesTotal: number;
    /** Per-document cache of decompressed /ObjStm streams (avoids module-level global state) */
    objStmCache: Map<number, Map<number, string>>;
}

export interface ExtractedPdfSignature {
    fieldName: string;
    sigObjNum: number;
    type: string;
    subFilter: string;
    byteRange: [number, number, number, number];
    /** Exact byte span [startOf'<', byteAfter'>'] of /Contents in the PDF buffer, if resolvable */
    contentsSpan?: [number, number];
    contentsDer: Buffer;
    contentsHexRaw: string;
    reason?: string;
    location?: string;
    contactInfo?: string;
    name?: string;
    signingDate?: string;
    /** Extracted DocMDP /P permission level (1, 2, or 3) if this is a certification signature */
    docMdpPermission?: 1 | 2 | 3;
    /** Extracted FieldMDP locking policy if present in /Reference */
    fieldMdp?: { action: 'All' | 'Include' | 'Exclude'; fields?: string[] };
    /** True if the PDF signature dictionary contains a /Cert entry (forbidden for ETSI.CAdES.detached) */
    hasCertEntry?: boolean;
    /** True if the PDF signature dictionary contains a /Reference entry (forbidden for DocTimeStamp) */
    hasReferenceEntry?: boolean;
}

export interface EmptySignatureField {
    fieldName: string;
    objNum: number;
    genNum: number;
    body: string;
    rect?: [number, number, number, number];
    pageRef?: PdfRef;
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
    const xrefStreamObjNums = new Set<number>();
    const inflateBudget = { total: 0 };
    const MAX_PREV_HOPS = 128;
    let prevHops = 0;
    let currentXrefOffset: number | undefined = startXref;
    let isFirst = true;

    while (currentXrefOffset !== undefined && !visited.has(currentXrefOffset)) {
        if (++prevHops > MAX_PREV_HOPS) {
            throw new Error(`PDF /Prev xref chain exceeds maximum depth (${MAX_PREV_HOPS})`);
        }
        visited.add(currentXrefOffset);
        const section = parseXrefSection(pdf, currentXrefOffset, inflateBudget);
        if (hasDuplicateDictKeys(section.trailerDict)) {
            throw new Error('Invalid PDF: trailer or XRef stream dictionary contains duplicate keys');
        }
        if (section.xrefStreamObjNum !== undefined) {
            xrefStreamObjNums.add(section.xrefStreamObjNum);
        }
        if (isFirst) {
            usesXrefStream = section.isStream;
            firstTrailerDict = section.trailerDict;
            isFirst = false;
        }

        // Build per-revision entries: in hybrid-reference PDFs, /XRefStm overrides
        // the same revision's classic table entries (e.g. compressed objects in /ObjStm)
        const revisionEntries = new Map<number, XrefEntry>(section.entries);
        const xrefStmStr = extractDictEntry(section.trailerDict, 'XRefStm');
        if (xrefStmStr) {
            const stmOffset = parseInt(xrefStmStr.trim(), 10);
            if (!Number.isNaN(stmOffset) && !visited.has(stmOffset)) {
                visited.add(stmOffset);
                const stmSection = parseXrefSection(pdf, stmOffset, inflateBudget);
                if (stmSection.xrefStreamObjNum !== undefined) {
                    xrefStreamObjNums.add(stmSection.xrefStreamObjNum);
                }
                for (const [objNum, entry] of stmSection.entries) {
                    revisionEntries.set(objNum, entry);
                }
            }
        }

        // Older revisions must NOT overwrite newer revisions
        for (const [objNum, entry] of revisionEntries) {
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
    const isEncrypted = Boolean(extractDictEntry(firstTrailerDict, 'Encrypt'));

    const firstSizeStr = extractDictEntry(firstTrailerDict, 'Size');
    const firstSize = firstSizeStr ? parseInt(firstSizeStr.trim(), 10) : maxObjNum + 1;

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
        isEncrypted,
        xrefOffsets: visited,
        xrefStreamObjNums,
        size: Number.isNaN(firstSize) ? maxObjNum + 1 : Math.max(firstSize, maxObjNum + 1),
        inflatedBytesTotal: inflateBudget.total,
        objStmCache: new Map(),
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
    inflateBudget: { total: number },
): { isStream: boolean; entries: Map<number, XrefEntry>; trailerDict: string; xrefStreamObjNum?: number } {
    let pos = offset;
    while (pos < pdf.length && (pdf[pos] === 0x20 || pdf[pos] === 0x09 || pdf[pos] === 0x0a || pdf[pos] === 0x0d)) {
        pos++;
    }
    const head = pdf.subarray(pos, Math.min(pdf.length, pos + 16)).toString('latin1');
    if (head.startsWith('xref')) {
        return parseClassicXrefTable(pdf, pos);
    }
    return parseXrefStream(pdf, pos, inflateBudget);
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
    const dictStart = findDictStart(afterTrailer);
    if (dictStart === -1) {
        throw new Error('Invalid PDF: missing trailer dictionary');
    }
    const trailerDict = readBalancedDict(afterTrailer, dictStart);
    return { isStream: false, entries, trailerDict };
}

function parseXrefStream(
    pdf: Buffer,
    offset: number,
    inflateBudget: { total: number },
): { isStream: boolean; entries: Map<number, XrefEntry>; trailerDict: string; xrefStreamObjNum?: number } {
    const objHeaderMatch = /^\s*(\d+)\s+\d+\s+obj\b/.exec(
        pdf.subarray(offset, Math.min(pdf.length, offset + 48)).toString('latin1'),
    );
    const xrefStreamObjNum = objHeaderMatch ? parseInt(objHeaderMatch[1]!, 10) : undefined;
    const { dictStr, streamData } = readIndirectStreamObject(pdf, offset);
    const decoded = decodeStreamData(dictStr, streamData, inflateBudget);

    const wStr = extractDictEntry(dictStr, 'W');
    if (!wStr) {
        throw new Error('Invalid XRef stream: missing /W');
    }
    const wNums = parseNumberArray(wStr);
    if (wNums.length !== 3) {
        throw new Error(`Invalid XRef stream /W: ${wStr}`);
    }
    const [w0, w1, w2] = wNums as [number, number, number];
    if (w0 < 0 || w1 < 0 || w2 < 0 || w0 > 8 || w1 > 8 || w2 > 8) {
        throw new Error(`Invalid XRef stream /W widths: ${wStr}`);
    }
    const rowSize = w0 + w1 + w2;
    if (rowSize === 0) {
        throw new Error('Invalid XRef stream: /W row size cannot be 0');
    }

    const sizeStr = extractDictEntry(dictStr, 'Size');
    const size = sizeStr ? parseInt(sizeStr.trim(), 10) : 0;

    const indexStr = extractDictEntry(dictStr, 'Index');
    const indexPairs = indexStr ? parseNumberArray(indexStr) : [0, size];

    const MAX_XREF_ENTRIES = 2_000_000;
    const entries = new Map<number, XrefEntry>();
    let cursor = 0;
    let totalEntries = 0;
    for (let p = 0; p + 1 < indexPairs.length; p += 2) {
        const firstObj = indexPairs[p]!;
        const count = indexPairs[p + 1]!;
        if (count < 0) continue;
        for (let i = 0; i < count; i++) {
            if (cursor + rowSize > decoded.length) break;
            if (++totalEntries > MAX_XREF_ENTRIES) {
                throw new Error(`XRef stream exceeds maximum supported entry count (${MAX_XREF_ENTRIES})`);
            }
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

    return { isStream: true, entries, trailerDict: dictStr, xrefStreamObjNum };
}

function readUIntBE(buf: Buffer, offset: number, width: number): number {
    let val = 0;
    for (let i = 0; i < width; i++) {
        val = val * 256 + buf[offset + i]!;
    }
    return val;
}

const MAX_INFLATE_BYTES = 50 * 1024 * 1024; // 50 MiB per-stream zip-bomb protection
const MAX_TOTAL_INFLATE_BYTES = 100 * 1024 * 1024; // 100 MiB cumulative per-document budget
const MAX_DSS_STREAM_ENTRIES = 1000;

function decodeStreamData(
    dictStr: string,
    rawStream: Buffer,
    budget?: ParsedPdfDocument | { total: number },
): Buffer {
    const filter = extractDictEntry(dictStr, 'Filter');
    let data = rawStream;
    if (filter && filter.includes('FlateDecode')) {
        const currentTotal = budget
            ? 'inflatedBytesTotal' in budget
                ? budget.inflatedBytesTotal
                : budget.total
            : 0;
        const remaining = budget ? Math.max(0, MAX_TOTAL_INFLATE_BYTES - currentTotal) : MAX_INFLATE_BYTES;
        const limit = Math.min(MAX_INFLATE_BYTES, remaining);
        data = inflateSync(rawStream, { maxOutputLength: limit });
        if (budget) {
            if ('inflatedBytesTotal' in budget) {
                budget.inflatedBytesTotal += data.length;
            } else {
                budget.total += data.length;
            }
        }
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

function readIndirectStreamObject(
    pdf: Buffer,
    offset: number,
): { dictStr: string; streamData: Buffer } {
    // Parse dictionary starting after `obj` using comment-aware findDictStart, then locate `stream` right after it
    const objMarker = Buffer.from('obj', 'ascii');
    const objAbsPos = pdf.indexOf(objMarker, offset);
    if (objAbsPos === -1) {
        throw new Error(`Expected indirect object at offset ${offset}`);
    }
    const afterObjPos = objAbsPos + objMarker.length;
    const headerWindowEnd = Math.min(pdf.length, afterObjPos + 1024 * 1024);
    const headerSlice = pdf.subarray(afterObjPos, headerWindowEnd).toString('latin1');
    const dictStart = findDictStart(headerSlice);
    if (dictStart === -1) {
        throw new Error(`Expected dictionary in stream object at offset ${offset}`);
    }
    const dictStr = readBalancedDict(headerSlice, dictStart);
    const afterDictPos = afterObjPos + dictStart + dictStr.length;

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

function findEndObjOffset(pdf: Buffer, bodyStart: number): number {
    let i = bodyStart;
    const len = pdf.length;
    while (i < len) {
        const b = pdf[i]!;
        // Skip literal string (...)
        if (b === 0x28) {
            let depth = 1;
            i++;
            while (i < len && depth > 0) {
                if (pdf[i] === 0x5c) {
                    i += 2;
                    continue;
                }
                if (pdf[i] === 0x28) depth++;
                else if (pdf[i] === 0x29) depth--;
                i++;
            }
            continue;
        }
        // Skip comment %...\n
        if (b === 0x25) {
            while (i < len && pdf[i] !== 0x0a && pdf[i] !== 0x0d) i++;
            continue;
        }
        // Skip stream ... endstream
        if (
            b === 0x73 && // 's'
            i + 6 <= len &&
            pdf[i + 1] === 0x74 &&
            pdf[i + 2] === 0x72 &&
            pdf[i + 3] === 0x65 &&
            pdf[i + 4] === 0x61 &&
            pdf[i + 5] === 0x6d &&
            (i === bodyStart || isPdfByteDelimiter(pdf[i - 1]!)) &&
            (pdf[i + 6] === 0x0a || pdf[i + 6] === 0x0d)
        ) {
            const endStreamIdx = pdf.indexOf(Buffer.from('endstream', 'ascii'), i + 6);
            if (endStreamIdx === -1) return -1;
            i = endStreamIdx + 9;
            continue;
        }
        // Match keyword `endobj` bounded by delimiters
        if (
            b === 0x65 && // 'e'
            i + 6 <= len &&
            pdf[i + 1] === 0x6e &&
            pdf[i + 2] === 0x64 &&
            pdf[i + 3] === 0x6f &&
            pdf[i + 4] === 0x62 &&
            pdf[i + 5] === 0x6a &&
            (i === bodyStart || isPdfByteDelimiter(pdf[i - 1]!)) &&
            (i + 6 >= len || isPdfByteDelimiter(pdf[i + 6]!))
        ) {
            return i;
        }
        i++;
    }
    return -1;
}

function isPdfByteDelimiter(b: number): boolean {
    return (
        b === 0x20 ||
        b === 0x09 ||
        b === 0x0d ||
        b === 0x0a ||
        b === 0x0c ||
        b === 0x00 ||
        b === 0x28 ||
        b === 0x29 ||
        b === 0x3c ||
        b === 0x3e ||
        b === 0x5b ||
        b === 0x5d ||
        b === 0x7b ||
        b === 0x7d ||
        b === 0x2f ||
        b === 0x25
    );
}

function findObjectBodyStart(pdf: Buffer, objNum: number, genNum: number, offset: number): number {
    // Strictly validate that `N G obj` matches at the recorded xref offset (fail-closed; avoids O(N*M) scan)
    const probe = pdf.subarray(offset, Math.min(pdf.length, offset + 64)).toString('latin1');
    const m = /^\s*(\d+)\s+(\d+)\s+obj\b/.exec(probe);
    if (m && parseInt(m[1]!, 10) === objNum && parseInt(m[2]!, 10) === genNum) {
        return offset + m[0].length;
    }
    return -1;
}

/**
 * Resolves and returns the raw text body (between `obj` and `endobj`) of an indirect PDF object.
 * Supports both regular objects and compressed objects inside /ObjStm streams.
 */
export function getObjectBody(doc: ParsedPdfDocument, objNum: number): string | undefined {
    const entry = doc.xref.get(objNum);
    if (!entry || entry.type === 'free') return undefined;

    if (entry.type === 'offset') {
        const bodyStart = findObjectBodyStart(doc.pdf, objNum, entry.genNum, entry.offset);
        if (bodyStart === -1) return undefined;
        const endObjPos = findEndObjOffset(doc.pdf, bodyStart);
        if (endObjPos === -1) return undefined;
        return doc.pdf.subarray(bodyStart, endObjPos).toString('latin1').trim();
    }

    // Compressed object inside /ObjStm
    let stmObjects = doc.objStmCache.get(entry.objStmNum);
    if (!stmObjects) {
        stmObjects = parseObjectStream(doc, entry.objStmNum);
        doc.objStmCache.set(entry.objStmNum, stmObjects);
    }
    return stmObjects.get(objNum);
}

function parseObjectStream(doc: ParsedPdfDocument, objStmNum: number): Map<number, string> {
    const result = new Map<number, string>();
    const entry = doc.xref.get(objStmNum);
    if (!entry || entry.type !== 'offset') return result;

    const { dictStr, streamData } = readIndirectStreamObject(doc.pdf, entry.offset);
    const decoded = decodeStreamData(dictStr, streamData, doc).toString('latin1');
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
    const visited = new Set<number>();
    const visit = (ref: PdfRef): void => {
        if (visited.has(ref.objNum)) return;
        visited.add(ref.objNum);
        const body = getObjectBody(doc, ref.objNum);
        if (!body) return;
        const typeVal = decodePdfName(extractDictEntry(body, 'Type')?.trim() ?? '');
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
 * Resolves the dimensions (in PDF points) and inherited `/Rotate` angle of a page
 * by walking up /Parent nodes (ISO 32000-1 §7.7.3.4).
 * Prefers /CropBox anywhere in the inheritance chain before falling back to /MediaBox.
 */
export function getPageDimensions(
    doc: ParsedPdfDocument,
    pageRef: PdfRef,
): { width: number; height: number; originX: number; originY: number; rotate: number } {
    let currentRef: PdfRef | undefined = pageRef;
    const visited = new Set<number>();
    let cropBoxNums: number[] | undefined;
    let mediaBoxNums: number[] | undefined;
    let rotate: number | undefined;

    while (currentRef && !visited.has(currentRef.objNum)) {
        visited.add(currentRef.objNum);
        const body = getObjectBody(doc, currentRef.objNum);
        if (!body) break;

        if (!cropBoxNums) {
            const cropStr = resolveValue(doc, extractDictEntry(body, 'CropBox'));
            if (cropStr) {
                const nums = parseNumberArray(cropStr);
                if (nums.length >= 4) cropBoxNums = nums;
            }
        }
        if (!mediaBoxNums) {
            const mediaStr = resolveValue(doc, extractDictEntry(body, 'MediaBox'));
            if (mediaStr) {
                const nums = parseNumberArray(mediaStr);
                if (nums.length >= 4) mediaBoxNums = nums;
            }
        }
        if (rotate === undefined) {
            const rotStr = resolveValue(doc, extractDictEntry(body, 'Rotate'));
            if (rotStr) {
                const parsedRot = parseInt(rotStr.trim(), 10);
                if (!Number.isNaN(parsedRot)) {
                    rotate = ((parsedRot % 360) + 360) % 360;
                }
            }
        }

        const parentVal = extractDictEntry(body, 'Parent');
        currentRef = parentVal ? parseRef(parentVal) : undefined;
    }

    const boxNums = cropBoxNums ?? mediaBoxNums;
    if (boxNums) {
        const [llx, lly, urx, ury] = boxNums as [number, number, number, number];
        return {
            originX: llx,
            originY: lly,
            width: Math.abs(urx - llx),
            height: Math.abs(ury - lly),
            rotate: rotate ?? 0,
        };
    }

    return { originX: 0, originY: 0, width: 595, height: 842, rotate: rotate ?? 0 };
}

/**
 * Collects all fully-qualified field names (/T) across the entire AcroForm tree
 * (including unsigned/empty signature placeholders and non-signature form fields).
 */
export function collectAllFieldNames(doc: ParsedPdfDocument): Set<string> {
    const names = new Set<string>();
    const catalogBody = getObjectBody(doc, doc.rootRef.objNum);
    if (!catalogBody) return names;

    const acroFormRaw = resolveValue(doc, extractDictEntry(catalogBody, 'AcroForm'));
    if (!acroFormRaw) return names;

    const fieldsRaw = resolveValue(doc, extractDictEntry(acroFormRaw, 'Fields'));
    if (!fieldsRaw) return names;

    const visited = new Set<number>();
    const visit = (fieldRef: PdfRef, parentName = ''): void => {
        if (visited.has(fieldRef.objNum)) return;
        visited.add(fieldRef.objNum);
        const body = getObjectBody(doc, fieldRef.objNum);
        if (!body) return;

        const tRaw = extractDictEntry(body, 'T');
        const localName = tRaw ? decodePdfString(tRaw) : '';
        const fullName = parentName && localName ? `${parentName}.${localName}` : localName || parentName;
        if (fullName) names.add(fullName);

        const kidsVal = resolveValue(doc, extractDictEntry(body, 'Kids'));
        if (kidsVal) {
            for (const kidRef of parseRefArray(kidsVal)) {
                visit(kidRef, fullName);
            }
        }
    };

    for (const fieldRef of parseRefArray(fieldsRaw)) {
        visit(fieldRef);
    }
    return names;
}

/**
 * Finds a pre-existing EMPTY signature field (`/FT /Sig` with no `/V`) by fully-qualified `/T` name.
 * Allows signing directly into template signature fields per ISO 32000-1 §12.7.4.5.
 */
export function findEmptySignatureField(
    doc: ParsedPdfDocument,
    targetFieldName: string,
): EmptySignatureField | undefined {
    const catalogBody = getObjectBody(doc, doc.rootRef.objNum);
    if (!catalogBody) return undefined;

    const acroFormRaw = resolveValue(doc, extractDictEntry(catalogBody, 'AcroForm'));
    if (!acroFormRaw) return undefined;

    const fieldsRaw = resolveValue(doc, extractDictEntry(acroFormRaw, 'Fields'));
    if (!fieldsRaw) return undefined;

    const visited = new Set<number>();
    const visit = (fieldRef: PdfRef, parentName = ''): EmptySignatureField | undefined => {
        if (visited.has(fieldRef.objNum)) return undefined;
        visited.add(fieldRef.objNum);
        const body = getObjectBody(doc, fieldRef.objNum);
        if (!body) return undefined;

        const tRaw = extractDictEntry(body, 'T');
        const localName = tRaw ? decodePdfString(tRaw) : '';
        const fullName = parentName && localName ? `${parentName}.${localName}` : localName || parentName;

        const ft = decodePdfName(extractDictEntry(body, 'FT')?.trim() ?? '');
        const hasV = Boolean(extractDictEntry(body, 'V'));
        if (fullName === targetFieldName && ft === '/Sig' && !hasV) {
            const rectRaw = resolveValue(doc, extractDictEntry(body, 'Rect'));
            const rectNums = rectRaw ? parseNumberArray(rectRaw) : [];
            const rect =
                rectNums.length === 4
                    ? (rectNums as [number, number, number, number])
                    : undefined;
            const pRaw = extractDictEntry(body, 'P');
            const pageRef = pRaw ? parseRef(pRaw) : undefined;
            return {
                fieldName: fullName,
                objNum: fieldRef.objNum,
                genNum: fieldRef.genNum,
                body,
                rect,
                pageRef,
            };
        }

        const kidsVal = resolveValue(doc, extractDictEntry(body, 'Kids'));
        if (kidsVal) {
            for (const kidRef of parseRefArray(kidsVal)) {
                const found = visit(kidRef, fullName);
                if (found) return found;
            }
        }
        return undefined;
    };

    for (const fieldRef of parseRefArray(fieldsRaw)) {
        const found = visit(fieldRef);
        if (found) return found;
    }
    return undefined;
}

function extractFieldMdp(
    doc: ParsedPdfDocument,
    sigBody: string,
): { action: 'All' | 'Include' | 'Exclude'; fields?: string[] } | undefined {
    const refArrRaw = resolveValue(doc, extractDictEntry(sigBody, 'Reference'));
    if (!refArrRaw) return undefined;

    const sigRefDicts: string[] = [];
    for (const r of parseRefArray(refArrRaw)) {
        const resolved = getObjectBody(doc, r.objNum);
        if (resolved) sigRefDicts.push(resolved);
    }
    let scanPos = 0;
    while (scanPos < refArrRaw.length) {
        const dictIdx = refArrRaw.indexOf('<<', scanPos);
        if (dictIdx === -1) break;
        const dict = readBalancedDict(refArrRaw, dictIdx);
        sigRefDicts.push(dict);
        scanPos = dictIdx + dict.length;
    }

    for (const sigRef of sigRefDicts) {
        const method = decodePdfName(extractDictEntry(sigRef, 'TransformMethod')?.trim() ?? '');
        if (method !== '/FieldMDP') continue;
        const tpRaw = resolveValue(doc, extractDictEntry(sigRef, 'TransformParams'));
        if (!tpRaw) continue;
        const actionRaw = decodePdfName(extractDictEntry(tpRaw, 'Action')?.trim() ?? '').replace(/^\//, '');
        if (actionRaw !== 'All' && actionRaw !== 'Include' && actionRaw !== 'Exclude') continue;
        const fieldsRaw = resolveValue(doc, extractDictEntry(tpRaw, 'Fields'));
        let fields: string[] | undefined;
        if (fieldsRaw) {
            fields = [];
            const strRegex = /(\((?:\\.|[^\\)])*\)|<[0-9A-Fa-f\s]+>)/g;
            let m: RegExpExecArray | null;
            while ((m = strRegex.exec(fieldsRaw)) !== null) {
                fields.push(decodePdfString(m[1]!));
            }
        }
        return { action: actionRaw, fields };
    }
    return undefined;
}

function extractDocMdpPermission(doc: ParsedPdfDocument, sigBody: string): 1 | 2 | 3 | undefined {
    const refArrRaw = resolveValue(doc, extractDictEntry(sigBody, 'Reference'));
    if (!refArrRaw) return undefined;

    // Collect every individual /SigRef dictionary (both inline << ... >> and indirect N G R inside /Reference [...])
    const sigRefDicts: string[] = [];
    for (const r of parseRefArray(refArrRaw)) {
        const resolved = getObjectBody(doc, r.objNum);
        if (resolved) sigRefDicts.push(resolved);
    }
    let scanPos = 0;
    while (scanPos < refArrRaw.length) {
        const dictIdx = refArrRaw.indexOf('<<', scanPos);
        if (dictIdx === -1) break;
        const dict = readBalancedDict(refArrRaw, dictIdx);
        sigRefDicts.push(dict);
        scanPos = dictIdx + dict.length;
    }

    for (const sigRef of sigRefDicts) {
        const method = decodePdfName(extractDictEntry(sigRef, 'TransformMethod')?.trim() ?? '');
        if (method !== '/DocMDP') continue;
        const tpRaw = resolveValue(doc, extractDictEntry(sigRef, 'TransformParams'));
        if (!tpRaw) return 2; // ISO 32000-1 §12.8.2.2.2 default /P is 2
        const pVal = extractDictEntry(tpRaw, 'P');
        if (pVal) {
            const pNum = parseInt(pVal.trim(), 10);
            if (pNum === 1 || pNum === 2 || pNum === 3) {
                return pNum;
            }
        }
        return 2;
    }
    return undefined;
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
    const visitedFields = new Set<number>();

    const inspectField = (fieldRef: PdfRef, parentName = ''): void => {
        if (visitedFields.has(fieldRef.objNum)) return;
        visitedFields.add(fieldRef.objNum);
        const body = getObjectBody(doc, fieldRef.objNum);
        if (!body) return;

        const tRaw = extractDictEntry(body, 'T');
        const localName = tRaw ? decodePdfString(tRaw) : '';
        const fullName = parentName && localName ? `${parentName}.${localName}` : localName || parentName;

        const ft = decodePdfName(extractDictEntry(body, 'FT')?.trim() ?? '');
        const vVal = extractDictEntry(body, 'V');
        if (vVal && (ft === '/Sig' || !ft)) {
            const vRef = parseRef(vVal);
            const sigObjNum = vRef ? vRef.objNum : fieldRef.objNum;
            const sigBody = vRef ? getObjectBody(doc, vRef.objNum) : vVal;
            if (sigBody && !seenSigObjs.has(sigObjNum)) {
                if (hasDuplicateDictKeys(sigBody)) {
                    throw new Error(`Signature dictionary object ${sigObjNum} contains duplicate keys`);
                }
                const byteRangeStr = extractDictEntry(sigBody, 'ByteRange');
                const contentsStr = extractDictEntry(sigBody, 'Contents');
                if (byteRangeStr || contentsStr || ft === '/Sig') {
                    if (!byteRangeStr || !contentsStr) {
                        throw new Error(`Malformed signature object ${sigObjNum}: missing /ByteRange or /Contents`);
                    }
                    const br = parseNumberArray(byteRangeStr);
                    if (br.length !== 4) {
                        throw new Error(`Malformed /ByteRange in signature object ${sigObjNum} (expected 4 integers)`);
                    }
                    seenSigObjs.add(sigObjNum);
                    const trimmedContents = contentsStr.trim();
                    if (!/^<[0-9A-Fa-f\s]*>$/.test(trimmedContents)) {
                        throw new Error(`Malformed non-hex /Contents in signature object ${sigObjNum}`);
                    }
                    const hexRaw = trimmedContents.slice(1, -1).replace(/\s+/g, '');
                    if (hexRaw.length === 0 || hexRaw.length % 2 !== 0) {
                        throw new Error(`Invalid hex length in /Contents of signature object ${sigObjNum}`);
                    }
                    const rawContentsBuf = Buffer.from(hexRaw, 'hex');
                    const trimmedDer = trimDerPadding(rawContentsBuf);
                    // Verify all trailing padding bytes outside the ASN.1 DER envelope are strictly 0x00
                    for (let p = trimmedDer.length; p < rawContentsBuf.length; p++) {
                        if (rawContentsBuf[p] !== 0x00) {
                            throw new Error(
                                `Non-zero trailing bytes found in /Contents padding of signature object ${sigObjNum}`,
                            );
                        }
                    }
                    const subFilter = decodePdfName((extractDictEntry(sigBody, 'SubFilter') ?? '').trim()).replace(/^\//, '');
                    const type = decodePdfName((extractDictEntry(sigBody, 'Type') ?? '/Sig').trim()).replace(/^\//, '');

                        // Locate exact byte span of /Contents <...> in the PDF buffer for ByteRange gap binding
                        let contentsSpan: [number, number] | undefined;
                        const sigEntry = doc.xref.get(sigObjNum);
                        if (sigEntry && sigEntry.type === 'offset') {
                            const objMarkerPos = doc.pdf.indexOf(Buffer.from('obj', 'ascii'), sigEntry.offset);
                            if (objMarkerPos !== -1) {
                                const rawBodyStart = objMarkerPos + 3;
                                const rawEndObj = findEndObjOffset(doc.pdf, rawBodyStart);
                                if (rawEndObj !== -1) {
                                    const rawBodyStr = doc.pdf
                                        .subarray(rawBodyStart, rawEndObj)
                                        .toString('latin1');
                                    const cSpan = findDictEntrySpan(rawBodyStr, 'Contents');
                                    if (cSpan) {
                                        contentsSpan = [
                                            rawBodyStart + cSpan.valStart,
                                            rawBodyStart + cSpan.valEnd,
                                        ];
                                    }
                                }
                            }
                        }

                        const docMdpPermission = extractDocMdpPermission(doc, sigBody);
                        const fieldMdp = extractFieldMdp(doc, sigBody);

                        signatures.push({
                            fieldName: fullName || `Signature_${sigObjNum}`,
                            sigObjNum,
                            type,
                            subFilter,
                            byteRange: br as [number, number, number, number],
                            contentsSpan,
                            contentsDer: trimmedDer,
                            contentsHexRaw: hexRaw,
                            reason: optDecodePdfString(extractDictEntry(sigBody, 'Reason')),
                            location: optDecodePdfString(extractDictEntry(sigBody, 'Location')),
                            contactInfo: optDecodePdfString(extractDictEntry(sigBody, 'ContactInfo')),
                            name: optDecodePdfString(extractDictEntry(sigBody, 'Name')),
                            signingDate: optDecodePdfString(extractDictEntry(sigBody, 'M')),
                            docMdpPermission,
                            fieldMdp,
                            hasCertEntry: Boolean(extractDictEntry(sigBody, 'Cert')),
                            hasReferenceEntry: Boolean(extractDictEntry(sigBody, 'Reference')),
                        });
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
        return decodeStreamData(dictStr, streamData, doc);
    } catch {
        return undefined;
    }
}

/**
 * Extracts an optional `/TS` RFC 3161 timestamp stream from `/DSS /VRI` matching any candidate VRI key
 * (ETSI EN 319 142-1 §5.4.2.2 / ISO 32000-2 §12.8.4.3).
 */
export function extractVriTimestamp(
    doc: ParsedPdfDocument,
    dssInfo: ExtractedDssInfo,
    candidateVriKeys: string[],
): Buffer | undefined {
    if (!dssInfo.vriDictRaw) return undefined;
    for (const key of candidateVriKeys) {
        const entryRaw = extractDictEntry(dssInfo.vriDictRaw, key.toUpperCase());
        if (!entryRaw) continue;
        const entryBody = resolveValue(doc, entryRaw);
        if (!entryBody) continue;
        const tsVal = extractDictEntry(entryBody, 'TS');
        if (!tsVal) continue;
        const tsRef = parseRef(tsVal);
        if (tsRef) {
            const bytes = getStreamBytes(doc, tsRef.objNum);
            if (bytes && bytes.length > 0) return bytes;
        }
    }
    return undefined;
}

/**
 * Extracts decoded DER streams for all certificates, OCSP responses, and CRLs in /DSS.
 */
export function extractDssStreams(doc: ParsedPdfDocument, dssInfo: ExtractedDssInfo): ExtractedDssStreams {
    const totalRefs =
        dssInfo.certsRefs.length + dssInfo.ocspsRefs.length + dssInfo.crlsRefs.length;
    if (totalRefs > MAX_DSS_STREAM_ENTRIES) {
        throw new Error(`DSS contains too many stream entries (${totalRefs} > ${MAX_DSS_STREAM_ENTRIES})`);
    }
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

function optDecodePdfString(raw: string | undefined): string | undefined {
    return raw ? decodePdfString(raw) : undefined;
}
