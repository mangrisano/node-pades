import { deflateSync } from 'node:zlib';
import type { PdfIndirectObject } from './appearance.js';
import { WIN_ANSI_EXTRA } from './encoding.js';

export interface ParsedTtfMetrics {
    postScriptName: string;
    unitsPerEm: number;
    bbox: [number, number, number, number];
    ascent: number;
    descent: number;
    capHeight: number;
    italicAngle: number;
    /** ISO 32000-1 Table 123 FontDescriptor /Flags (Nonsymbolic + optional FixedPitch / Italic) */
    flags: number;
    /** Glyph widths in 1/1000 em for WinAnsi char codes 32..255 */
    widths: number[];
    /** Advance width in 1/1000 em indexed by glyph ID */
    advanceWidths: number[];
    missingWidth: number;
    /** Lookup function mapping any Unicode code point to its TTF glyph ID (supports cmap Format 4 & Format 12) */
    lookupGlyphId: (codePoint: number) => number;
}

/**
 * Minimal zero-dependency TrueType (.ttf) table parser for embedding fonts in PDF/A
 * (/Subtype /TrueType + /FontDescriptor + /FontFile2 + /Widths).
 */
export function parseTtfMetrics(ttf: Buffer): ParsedTtfMetrics {
    if (ttf.length < 12) {
        throw new Error('Invalid TrueType font: buffer too small');
    }
    const sfnt = ttf.readUInt32BE(0);
    if (sfnt !== 0x00010000 && sfnt !== 0x74727565) {
        throw new Error('Unsupported font format: expected TrueType (.ttf) sfnt header');
    }

    const numTables = ttf.readUInt16BE(4);
    const tables = new Map<string, { offset: number; length: number }>();
    for (let i = 0; i < numTables; i++) {
        const entryOff = 12 + i * 16;
        if (entryOff + 16 > ttf.length) break;
        const tag = ttf.subarray(entryOff, entryOff + 4).toString('ascii');
        const offset = ttf.readUInt32BE(entryOff + 8);
        const length = ttf.readUInt32BE(entryOff + 12);
        if (offset + length <= ttf.length) {
            tables.set(tag, { offset, length });
        }
    }

    const head = tables.get('head');
    const hhea = tables.get('hhea');
    const maxp = tables.get('maxp');
    const hmtx = tables.get('hmtx');
    const cmap = tables.get('cmap');
    if (!head || !hhea || !maxp || !hmtx || !cmap || head.length < 44 || hhea.length < 36 || maxp.length < 6) {
        throw new Error('Invalid TrueType font: missing or truncated required tables (head/hhea/maxp/hmtx/cmap)');
    }

    const unitsPerEm = ttf.readUInt16BE(head.offset + 18);
    if (unitsPerEm === 0) {
        throw new Error('Invalid TrueType font: unitsPerEm cannot be 0');
    }
    const scale = (v: number) => Math.round((v * 1000) / unitsPerEm);

    const xMin = scale(ttf.readInt16BE(head.offset + 36));
    const yMin = scale(ttf.readInt16BE(head.offset + 38));
    const xMax = scale(ttf.readInt16BE(head.offset + 40));
    const yMax = scale(ttf.readInt16BE(head.offset + 42));

    const ascent = scale(ttf.readInt16BE(hhea.offset + 4));
    const descent = scale(ttf.readInt16BE(hhea.offset + 6));
    const numberOfHMetrics = ttf.readUInt16BE(hhea.offset + 34);
    const numGlyphs = ttf.readUInt16BE(maxp.offset + 4);

    // Optional post table for italicAngle and isFixedPitch
    let italicAngle = 0;
    let isFixedPitch = false;
    const post = tables.get('post');
    if (post && post.length >= 8) {
        italicAngle = Math.round(ttf.readInt32BE(post.offset + 4) / 65536);
        if (post.length >= 16) {
            isFixedPitch = ttf.readUInt32BE(post.offset + 12) !== 0;
        }
    }
    // ISO 32000-1 Table 123: bit 1 = FixedPitch (1), bit 6 = Nonsymbolic (32), bit 7 = Italic (64)
    const flags = 32 | (isFixedPitch ? 1 : 0) | (italicAngle !== 0 ? 64 : 0);

    // Optional OS/2 table for sCapHeight
    let capHeight = Math.round(ascent * 0.72);
    const os2 = tables.get('OS/2');
    if (os2 && os2.length >= 90) {
        const version = ttf.readUInt16BE(os2.offset);
        if (version >= 2) {
            const rawCap = ttf.readInt16BE(os2.offset + 88);
            if (rawCap > 0) capHeight = scale(rawCap);
        }
    }

    // Extract PostScript name from 'name' table (nameID = 6)
    const postScriptName = extractPostScriptName(ttf, tables.get('name')) ?? 'EmbeddedTTF';

    // Read advanceWidth for each glyph from hmtx (bounds-checked)
    const advanceWidths = new Array<number>(numGlyphs);
    const hmtxEnd = hmtx.offset + hmtx.length;
    let lastAdv = 0;
    for (let g = 0; g < numGlyphs; g++) {
        if (g < numberOfHMetrics && hmtx.offset + g * 4 + 2 <= hmtxEnd) {
            lastAdv = ttf.readUInt16BE(hmtx.offset + g * 4);
        }
        advanceWidths[g] = scale(lastAdv);
    }

    // Build Unicode -> GID lookup supporting both cmap Format 12 (full Unicode) and Format 4 (BMP)
    const lookupGlyphId = buildCmapLookup(ttf, cmap.offset, cmap.length);
    const missingWidth = advanceWidths[0] ?? 500;
    const widths: number[] = [];
    for (let code = 32; code <= 255; code++) {
        const cp = WIN_ANSI_EXTRA[code] ?? code;
        const gid = lookupGlyphId(cp);
        widths.push(advanceWidths[gid] ?? missingWidth);
    }

    return {
        postScriptName,
        unitsPerEm,
        bbox: [xMin, yMin, xMax, yMax],
        ascent,
        descent,
        capHeight,
        italicAngle,
        flags,
        widths,
        advanceWidths,
        missingWidth,
        lookupGlyphId,
    };
}

/**
 * Returns true if any character in `lines` falls outside WinAnsi (CP1252) and requires
 * a composite Type0 / CIDFontType2 Unicode font (e.g. Polish, Romanian, Czech, Greek, Cyrillic, CJK).
 */
export function needsUnicodeCompositeFont(lines: string[]): boolean {
    const winAnsiExtraSet = new Set(Object.values(WIN_ANSI_EXTRA));
    for (const line of lines) {
        for (const ch of line) {
            const cp = ch.codePointAt(0)!;
            if (cp <= 0x7f || (cp >= 0xa0 && cp <= 0xff) || winAnsiExtraSet.has(cp)) {
                continue;
            }
            return true;
        }
    }
    return false;
}

/**
 * Builds PDF indirect objects for an embedded TrueType font (PDF/A compliant):
 * FontFile2 stream -> FontDescriptor -> TrueType Font dictionary (WinAnsi).
 */
export function buildEmbeddedTtfObjects(
    ttf: Buffer,
    allocateObjNum: () => number,
): { fontObjNum: number; objects: PdfIndirectObject[] } {
    const metrics = parseTtfMetrics(ttf);
    const compressed = deflateSync(ttf);

    const fontFileObjNum = allocateObjNum();
    const fontFileObj: PdfIndirectObject = {
        objNum: fontFileObjNum,
        content: Buffer.concat([
            Buffer.from(
                `<< /Length ${compressed.length} /Length1 ${ttf.length} /Filter /FlateDecode >>\nstream\n`,
                'latin1',
            ),
            compressed,
            Buffer.from('\nendstream', 'latin1'),
        ]),
    };

    const safeName = metrics.postScriptName.replace(/[^A-Za-z0-9_-]/g, '') || 'EmbeddedTTF';
    const descriptorObjNum = allocateObjNum();
    const descriptorObj: PdfIndirectObject = {
        objNum: descriptorObjNum,
        content: Buffer.from(
            `<< /Type /FontDescriptor /FontName /${safeName} /Flags ${metrics.flags} ` +
                `/FontBBox [${metrics.bbox.join(' ')}] /ItalicAngle ${metrics.italicAngle} ` +
                `/Ascent ${metrics.ascent} /Descent ${metrics.descent} /CapHeight ${metrics.capHeight} ` +
                `/StemV 80 /MissingWidth ${metrics.missingWidth} /FontFile2 ${fontFileObjNum} 0 R >>`,
            'latin1',
        ),
    };

    const fontObjNum = allocateObjNum();
    const fontObj: PdfIndirectObject = {
        objNum: fontObjNum,
        content: Buffer.from(
            `<< /Type /Font /Subtype /TrueType /BaseFont /${safeName} ` +
                `/Encoding /WinAnsiEncoding /FirstChar 32 /LastChar 255 ` +
                `/Widths [${metrics.widths.join(' ')}] /FontDescriptor ${descriptorObjNum} 0 R >>`,
            'latin1',
        ),
    };

    return {
        fontObjNum,
        objects: [fontFileObj, descriptorObj, fontObj],
    };
}

/**
 * Builds PDF indirect objects for a Unicode-capable composite TrueType font (ISO 32000-1 §9.7):
 * `/Subtype /Type0` + `/Encoding /Identity-H` + `CIDFontType2` + `/CIDToGIDMap /Identity` + `/ToUnicode` CMap.
 * Returns both the PDF objects and a line encoder emitting `<GGGG...>` 16-bit GID hex strings.
 */
export function buildEmbeddedUnicodeTtfObjects(
    ttf: Buffer,
    textLines: string[],
    allocateObjNum: () => number,
): {
    fontObjNum: number;
    objects: PdfIndirectObject[];
    encodeText: (line: string) => string;
} {
    const metrics = parseTtfMetrics(ttf);
    const compressed = deflateSync(ttf);

    // Collect every used (GID -> Unicode codePoint) mapping for /W and /ToUnicode
    const usedGidToUnicode = new Map<number, number>();
    for (const line of textLines) {
        for (const ch of line) {
            const cp = ch.codePointAt(0)!;
            const gid = metrics.lookupGlyphId(cp);
            if (!usedGidToUnicode.has(gid)) {
                usedGidToUnicode.set(gid, cp);
            }
        }
    }

    const fontFileObjNum = allocateObjNum();
    const fontFileObj: PdfIndirectObject = {
        objNum: fontFileObjNum,
        content: Buffer.concat([
            Buffer.from(
                `<< /Length ${compressed.length} /Length1 ${ttf.length} /Filter /FlateDecode >>\nstream\n`,
                'latin1',
            ),
            compressed,
            Buffer.from('\nendstream', 'latin1'),
        ]),
    };

    const safeName = metrics.postScriptName.replace(/[^A-Za-z0-9_-]/g, '') || 'EmbeddedTTF';
    const descriptorObjNum = allocateObjNum();
    const descriptorObj: PdfIndirectObject = {
        objNum: descriptorObjNum,
        content: Buffer.from(
            `<< /Type /FontDescriptor /FontName /${safeName} /Flags ${metrics.flags} ` +
                `/FontBBox [${metrics.bbox.join(' ')}] /ItalicAngle ${metrics.italicAngle} ` +
                `/Ascent ${metrics.ascent} /Descent ${metrics.descent} /CapHeight ${metrics.capHeight} ` +
                `/StemV 80 /MissingWidth ${metrics.missingWidth} /FontFile2 ${fontFileObjNum} 0 R >>`,
            'latin1',
        ),
    };

    // Build /W array: [ gid [width] ... ]
    const sortedGids = [...usedGidToUnicode.keys()].sort((a, b) => a - b);
    const wParts = sortedGids.map((gid) => `${gid} [${metrics.advanceWidths[gid] ?? metrics.missingWidth}]`);

    const cidFontObjNum = allocateObjNum();
    const cidFontObj: PdfIndirectObject = {
        objNum: cidFontObjNum,
        content: Buffer.from(
            `<< /Type /Font /Subtype /CIDFontType2 /BaseFont /${safeName} ` +
                `/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> ` +
                `/FontDescriptor ${descriptorObjNum} 0 R /DW ${metrics.missingWidth} ` +
                `/W [${wParts.join(' ')}] /CIDToGIDMap /Identity >>`,
            'latin1',
        ),
    };

    // Build /ToUnicode CMap stream (ISO 32000-1 §9.10.3 & Adobe TN #5411: max 100 entries per beginbfchar, omit GID 0)
    const bfCharLines = sortedGids
        .filter((gid) => gid !== 0)
        .map((gid) => {
            const cp = usedGidToUnicode.get(gid)!;
            const gidHex = gid.toString(16).toUpperCase().padStart(4, '0');
            let uniHex: string;
            if (cp <= 0xffff) {
                uniHex = cp.toString(16).toUpperCase().padStart(4, '0');
            } else {
                const adj = cp - 0x10000;
                const hi = 0xd800 + (adj >> 10);
                const lo = 0xdc00 + (adj & 0x3ff);
                uniHex =
                    hi.toString(16).toUpperCase().padStart(4, '0') +
                    lo.toString(16).toUpperCase().padStart(4, '0');
            }
            return `<${gidHex}> <${uniHex}>`;
        });
    const bfCharSections: string[] = [];
    for (let i = 0; i < bfCharLines.length; i += 100) {
        const chunk = bfCharLines.slice(i, i + 100);
        bfCharSections.push(`${chunk.length} beginbfchar\n${chunk.join('\n')}\nendbfchar\n`);
    }
    const cmapText =
        '/CIDInit /ProcSet findresource begin\n' +
        '12 dict begin\n' +
        'begincmap\n' +
        '/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n' +
        '/CMapName /Adobe-Identity-UCS def\n' +
        '/CMapType 2 def\n' +
        '1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n' +
        bfCharSections.join('') +
        'endcmap\n' +
        'CMapName currentdict /CMap defineresource pop\n' +
        'end\nend\n';
    const cmapBytes = Buffer.from(cmapText, 'ascii');
    const toUnicodeObjNum = allocateObjNum();
    const toUnicodeObj: PdfIndirectObject = {
        objNum: toUnicodeObjNum,
        content: Buffer.concat([
            Buffer.from(`<< /Length ${cmapBytes.length} >>\nstream\n`, 'latin1'),
            cmapBytes,
            Buffer.from('\nendstream', 'latin1'),
        ]),
    };

    const fontObjNum = allocateObjNum();
    const fontObj: PdfIndirectObject = {
        objNum: fontObjNum,
        content: Buffer.from(
            `<< /Type /Font /Subtype /Type0 /BaseFont /${safeName} ` +
                `/Encoding /Identity-H /DescendantFonts [${cidFontObjNum} 0 R] ` +
                `/ToUnicode ${toUnicodeObjNum} 0 R >>`,
            'latin1',
        ),
    };

    const encodeText = (line: string): string => {
        let hex = '';
        for (const ch of line) {
            const gid = metrics.lookupGlyphId(ch.codePointAt(0)!);
            hex += gid.toString(16).toUpperCase().padStart(4, '0');
        }
        return `<${hex}>`;
    };

    return {
        fontObjNum,
        objects: [fontFileObj, descriptorObj, cidFontObj, toUnicodeObj, fontObj],
        encodeText,
    };
}

function extractPostScriptName(
    ttf: Buffer,
    nameTable?: { offset: number; length: number },
): string | undefined {
    if (!nameTable || nameTable.length < 6) return undefined;
    const count = ttf.readUInt16BE(nameTable.offset + 2);
    const stringOffset = nameTable.offset + ttf.readUInt16BE(nameTable.offset + 4);

    for (let i = 0; i < count; i++) {
        const rec = nameTable.offset + 6 + i * 12;
        if (rec + 12 > ttf.length) break;
        const platformId = ttf.readUInt16BE(rec);
        const nameId = ttf.readUInt16BE(rec + 6);
        if (nameId !== 6) continue;
        const len = ttf.readUInt16BE(rec + 8);
        const off = stringOffset + ttf.readUInt16BE(rec + 10);
        if (off + len > ttf.length) continue;
        const raw = ttf.subarray(off, off + len);
        if (platformId === 3 || platformId === 0) {
            // UTF-16BE
            let out = '';
            for (let j = 0; j + 1 < raw.length; j += 2) {
                out += String.fromCharCode(raw.readUInt16BE(j));
            }
            if (out) return out;
        } else if (platformId === 1) {
            const out = raw.toString('latin1');
            if (out) return out;
        }
    }
    return undefined;
}

/**
 * Builds a Unicode code-point -> Glyph ID lookup function supporting both
 * cmap Format 12 (segmented full Unicode) and cmap Format 4 (BMP).
 */
function buildCmapLookup(
    ttf: Buffer,
    cmapOffset: number,
    cmapLength: number,
): (codePoint: number) => number {
    if (cmapLength < 4 || cmapOffset + 4 > ttf.length) return () => 0;
    const numSubtables = ttf.readUInt16BE(cmapOffset + 2);

    let format12Offset: number | undefined;
    let format4Offset: number | undefined;

    for (let i = 0; i < numSubtables; i++) {
        const rec = cmapOffset + 4 + i * 8;
        if (rec + 8 > ttf.length || rec + 8 > cmapOffset + cmapLength) break;
        const platformId = ttf.readUInt16BE(rec);
        const encodingId = ttf.readUInt16BE(rec + 2);
        const relOff = ttf.readUInt32BE(rec + 4);
        const absOff = cmapOffset + relOff;
        if (absOff + 2 > ttf.length) continue;
        const fmt = ttf.readUInt16BE(absOff);

        if (fmt === 12 && absOff + 16 <= ttf.length) {
            if (format12Offset === undefined || (platformId === 3 && encodingId === 10)) {
                format12Offset = absOff;
            }
        } else if (fmt === 4 && absOff + 14 <= ttf.length) {
            if (format4Offset === undefined || (platformId === 3 && (encodingId === 1 || encodingId === 10))) {
                format4Offset = absOff;
            }
        }
    }

    const lookupFormat12 = (cp: number): number => {
        if (format12Offset === undefined) return 0;
        const numGroups = ttf.readUInt32BE(format12Offset + 12);
        const groupsStart = format12Offset + 16;
        const maxGroups = Math.floor((Math.min(ttf.length, cmapOffset + cmapLength) - groupsStart) / 12);
        // Binary search over sorted SequentialMapGroup records (12 bytes each), clamped to table bounds
        let lo = 0;
        let hi = Math.min(numGroups, maxGroups) - 1;
        while (lo <= hi) {
            const mid = (lo + hi) >>> 1;
            const off = groupsStart + mid * 12;
            if (off + 12 > ttf.length) return 0;
            const startChar = ttf.readUInt32BE(off);
            const endChar = ttf.readUInt32BE(off + 4);
            if (cp < startChar) {
                hi = mid - 1;
            } else if (cp > endChar) {
                lo = mid + 1;
            } else {
                const startGid = ttf.readUInt32BE(off + 8);
                return (startGid + (cp - startChar)) & 0xffff;
            }
        }
        return 0;
    };

    const lookupFormat4 = (cp: number): number => {
        if (format4Offset === undefined || cp > 0xffff) return 0;
        const segCountX2 = ttf.readUInt16BE(format4Offset + 6);
        if (segCountX2 === 0 || segCountX2 % 2 !== 0) return 0;
        const segCount = segCountX2 / 2;
        const endCodesOff = format4Offset + 14;
        const startCodesOff = endCodesOff + segCount * 2 + 2;
        const idDeltaOff = startCodesOff + segCount * 2;
        const idRangeOff = idDeltaOff + segCount * 2;
        if (idRangeOff + segCount * 2 > ttf.length) return 0;

        for (let s = 0; s < segCount; s++) {
            const endCode = ttf.readUInt16BE(endCodesOff + s * 2);
            const startCode = ttf.readUInt16BE(startCodesOff + s * 2);
            if (startCode === 0xffff && endCode === 0xffff) break;
            if (cp < startCode || cp > endCode) continue;

            const idDelta = ttf.readInt16BE(idDeltaOff + s * 2);
            const rangeOffsetPos = idRangeOff + s * 2;
            const rangeOffset = ttf.readUInt16BE(rangeOffsetPos);
            if (rangeOffset === 0) {
                return (cp + idDelta) & 0xffff;
            }
            const glyphAddr = rangeOffsetPos + rangeOffset + (cp - startCode) * 2;
            if (glyphAddr + 2 <= ttf.length) {
                const g = ttf.readUInt16BE(glyphAddr);
                if (g !== 0) return (g + idDelta) & 0xffff;
            }
            return 0;
        }
        return 0;
    };

    return (cp: number): number => {
        if (format12Offset !== undefined) {
            const gid = lookupFormat12(cp);
            if (gid !== 0) return gid;
        }
        return lookupFormat4(cp);
    };
}
