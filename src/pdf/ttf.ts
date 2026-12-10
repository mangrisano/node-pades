import { deflateSync } from 'node:zlib';
import type { PdfIndirectObject } from './appearance.js';

export interface ParsedTtfMetrics {
    postScriptName: string;
    unitsPerEm: number;
    bbox: [number, number, number, number];
    ascent: number;
    descent: number;
    capHeight: number;
    italicAngle: number;
    /** Glyph widths in 1/1000 em for WinAnsi char codes 32..255 */
    widths: number[];
    missingWidth: number;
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
        tables.set(tag, { offset, length });
    }

    const head = tables.get('head');
    const hhea = tables.get('hhea');
    const maxp = tables.get('maxp');
    const hmtx = tables.get('hmtx');
    const cmap = tables.get('cmap');
    if (!head || !hhea || !maxp || !hmtx || !cmap) {
        throw new Error('Invalid TrueType font: missing required tables (head/hhea/maxp/hmtx/cmap)');
    }

    const unitsPerEm = ttf.readUInt16BE(head.offset + 18);
    const scale = (v: number) => Math.round((v * 1000) / unitsPerEm);

    const xMin = scale(ttf.readInt16BE(head.offset + 36));
    const yMin = scale(ttf.readInt16BE(head.offset + 38));
    const xMax = scale(ttf.readInt16BE(head.offset + 40));
    const yMax = scale(ttf.readInt16BE(head.offset + 42));

    const ascent = scale(ttf.readInt16BE(hhea.offset + 4));
    const descent = scale(ttf.readInt16BE(hhea.offset + 6));
    const numberOfHMetrics = ttf.readUInt16BE(hhea.offset + 34);
    const numGlyphs = ttf.readUInt16BE(maxp.offset + 4);

    // Optional post table for italicAngle
    let italicAngle = 0;
    const post = tables.get('post');
    if (post && post.length >= 8) {
        italicAngle = Math.round(ttf.readInt32BE(post.offset + 4) / 65536);
    }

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

    // Read advanceWidth for each glyph from hmtx
    const advanceWidths = new Array<number>(numGlyphs);
    let lastAdv = 0;
    for (let g = 0; g < numGlyphs; g++) {
        if (g < numberOfHMetrics) {
            lastAdv = ttf.readUInt16BE(hmtx.offset + g * 4);
        }
        advanceWidths[g] = scale(lastAdv);
    }

    // Parse cmap Format 4 (Unicode BMP) to map WinAnsi 32..255 -> glyphId
    const unicodeToGlyph = parseCmapFormat4(ttf, cmap.offset);
    const missingWidth = advanceWidths[0] ?? 500;
    const widths: number[] = [];
    for (let code = 32; code <= 255; code++) {
        const cp = WIN_ANSI_EXTRA[code] ?? code;
        const gid = unicodeToGlyph.get(cp) ?? 0;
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
        widths,
        missingWidth,
    };
}

/**
 * Builds PDF indirect objects for an embedded TrueType font (PDF/A compliant):
 * FontFile2 stream -> FontDescriptor -> TrueType Font dictionary.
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
            `<< /Type /FontDescriptor /FontName /${safeName} /Flags 32 ` +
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

function parseCmapFormat4(ttf: Buffer, cmapOffset: number): Map<number, number> {
    const map = new Map<number, number>();
    const numSubtables = ttf.readUInt16BE(cmapOffset + 2);

    let subtableOffset: number | undefined;
    for (let i = 0; i < numSubtables; i++) {
        const rec = cmapOffset + 4 + i * 8;
        const platformId = ttf.readUInt16BE(rec);
        const encodingId = ttf.readUInt16BE(rec + 2);
        const relOff = ttf.readUInt32BE(rec + 4);
        const absOff = cmapOffset + relOff;
        if (absOff + 2 <= ttf.length && ttf.readUInt16BE(absOff) === 4) {
            if (platformId === 3 && (encodingId === 1 || encodingId === 10)) {
                subtableOffset = absOff;
                break;
            }
            if (subtableOffset === undefined) {
                subtableOffset = absOff;
            }
        }
    }

    if (subtableOffset === undefined) return map;

    const segCount = ttf.readUInt16BE(subtableOffset + 6) / 2;
    const endCodesOff = subtableOffset + 14;
    const startCodesOff = endCodesOff + segCount * 2 + 2;
    const idDeltaOff = startCodesOff + segCount * 2;
    const idRangeOff = idDeltaOff + segCount * 2;

    for (let s = 0; s < segCount; s++) {
        const endCode = ttf.readUInt16BE(endCodesOff + s * 2);
        const startCode = ttf.readUInt16BE(startCodesOff + s * 2);
        const idDelta = ttf.readInt16BE(idDeltaOff + s * 2);
        const rangeOffsetPos = idRangeOff + s * 2;
        const rangeOffset = ttf.readUInt16BE(rangeOffsetPos);

        if (startCode === 0xffff && endCode === 0xffff) break;
        // Only need BMP range up to 0x20AC (covers all WinAnsi characters)
        if (startCode > 0x2200) continue;
        const cappedEnd = Math.min(endCode, 0x2200);

        for (let cp = startCode; cp <= cappedEnd; cp++) {
            let gid = 0;
            if (rangeOffset === 0) {
                gid = (cp + idDelta) & 0xffff;
            } else {
                const glyphAddr = rangeOffsetPos + rangeOffset + (cp - startCode) * 2;
                if (glyphAddr + 2 <= ttf.length) {
                    const g = ttf.readUInt16BE(glyphAddr);
                    if (g !== 0) {
                        gid = (g + idDelta) & 0xffff;
                    }
                }
            }
            if (gid !== 0) map.set(cp, gid);
        }
    }

    return map;
}

// WinAnsi (CP1252) 0x80..0x9F differences from Unicode Latin-1
const WIN_ANSI_EXTRA: Record<number, number> = {
    0x80: 0x20ac,
    0x82: 0x201a,
    0x83: 0x0192,
    0x84: 0x201e,
    0x85: 0x2026,
    0x86: 0x2020,
    0x87: 0x2021,
    0x88: 0x02c6,
    0x89: 0x2030,
    0x8a: 0x0160,
    0x8b: 0x2039,
    0x8c: 0x0152,
    0x8e: 0x017d,
    0x91: 0x2018,
    0x92: 0x2019,
    0x93: 0x201c,
    0x94: 0x201d,
    0x95: 0x2022,
    0x96: 0x2013,
    0x97: 0x2014,
    0x98: 0x02dc,
    0x99: 0x2122,
    0x9a: 0x0161,
    0x9b: 0x203a,
    0x9c: 0x0153,
    0x9e: 0x017e,
    0x9f: 0x0178,
};
