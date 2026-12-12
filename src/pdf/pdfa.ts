import { extractDictEntry, parseRefArray } from './dict.js';
import { getObjectBody, getStreamBytes, resolveValue, type ParsedPdfDocument } from './parser.js';

export interface PdfAInfo {
    isPdfA: boolean;
    /** PDF/A part number (1 = PDF/A-1, 2 = PDF/A-2, 3 = PDF/A-3, 4 = PDF/A-4) */
    part?: 1 | 2 | 3 | 4;
    /** PDF/A conformance level ('A', 'B', 'U', 'E', 'F') */
    conformance?: string;
}

export type OutputIntentColorSpace = 'DeviceRGB' | 'DeviceCMYK' | 'DeviceGray' | 'Unknown';

/**
 * Decodes an XMP metadata buffer (handling UTF-8, UTF-16BE, and UTF-16LE with or without BOM)
 * and extracts `pdfaid:part` and `pdfaid:conformance` (ISO 19005-1/2/3/4).
 */
export function parsePdfAFromXmp(xmpBytes: Buffer): PdfAInfo {
    let text: string;
    if (xmpBytes.length >= 2 && xmpBytes[0] === 0xfe && xmpBytes[1] === 0xff) {
        // UTF-16BE with BOM -> swap to UTF-16LE for Node Buffer.toString('utf16le')
        const swapped = Buffer.alloc(xmpBytes.length - 2);
        for (let i = 2; i + 1 < xmpBytes.length; i += 2) {
            swapped[i - 2] = xmpBytes[i + 1]!;
            swapped[i - 1] = xmpBytes[i]!;
        }
        text = swapped.toString('utf16le');
    } else if (xmpBytes.length >= 2 && xmpBytes[0] === 0xff && xmpBytes[1] === 0xfe) {
        text = xmpBytes.subarray(2).toString('utf16le');
    } else if (xmpBytes.length >= 4 && xmpBytes[0] === 0x00 && xmpBytes[2] === 0x00) {
        // BOM-less UTF-16BE
        const swapped = Buffer.alloc(xmpBytes.length);
        for (let i = 0; i + 1 < xmpBytes.length; i += 2) {
            swapped[i] = xmpBytes[i + 1]!;
            swapped[i + 1] = xmpBytes[i]!;
        }
        text = swapped.toString('utf16le');
    } else if (xmpBytes.length >= 4 && xmpBytes[1] === 0x00 && xmpBytes[3] === 0x00) {
        // BOM-less UTF-16LE
        text = xmpBytes.toString('utf16le');
    } else {
        text = xmpBytes.toString('utf8');
    }

    // Match both element form `<pdfaid:part>1</pdfaid:part>` and attribute form `pdfaid:part="1"`
    const partMatch =
        /<pdfaid:part\b[^>]*>\s*([1-4])\s*<\/pdfaid:part>/i.exec(text) ??
        /\bpdfaid:part\s*=\s*["']([1-4])["']/i.exec(text);
    if (!partMatch) {
        return { isPdfA: false };
    }

    const part = Number(partMatch[1]) as 1 | 2 | 3 | 4;
    const confMatch =
        /<pdfaid:conformance\b[^>]*>\s*([A-Za-z]+)\s*<\/pdfaid:conformance>/i.exec(text) ??
        /\bpdfaid:conformance\s*=\s*["']([A-Za-z]+)["']/i.exec(text);

    return {
        isPdfA: true,
        part,
        conformance: confMatch ? confMatch[1]!.toUpperCase() : undefined,
    };
}

/**
 * Inspects the Catalog `/Metadata` XMP stream (falling back to raw buffer scan) to detect
 * PDF/A conformance part and level.
 */
export function detectPdfAInfo(doc: ParsedPdfDocument): PdfAInfo {
    const catalogBody = getObjectBody(doc, doc.rootRef.objNum);
    if (catalogBody) {
        const metaRaw = extractDictEntry(catalogBody, 'Metadata');
        if (metaRaw) {
            const m = /^\s*(\d+)\s+\d+\s+R\s*$/.exec(metaRaw);
            if (m) {
                const streamBytes = getStreamBytes(doc, parseInt(m[1]!, 10));
                if (streamBytes && streamBytes.length > 0) {
                    // Catalog /Metadata XMP is authoritative: do not fall back to raw buffer scan
                    return parsePdfAFromXmp(streamBytes);
                }
            }
        }
    }

    // Fallback scan for inline/unreferenced XMP markers
    const asciiIdx = doc.pdf.indexOf(Buffer.from('pdfaid:part', 'ascii'));
    if (asciiIdx !== -1) {
        const slice = doc.pdf.subarray(Math.max(0, asciiIdx - 64), Math.min(doc.pdf.length, asciiIdx + 256));
        const info = parsePdfAFromXmp(slice);
        return info.isPdfA ? info : { isPdfA: true };
    }
    return { isPdfA: false };
}

/**
 * Inspects Catalog `/OutputIntents` (`GTS_PDFA1`) to determine the document's OutputIntent color space.
 */
export function detectOutputIntentColorSpace(doc: ParsedPdfDocument): OutputIntentColorSpace {
    const catalogBody = getObjectBody(doc, doc.rootRef.objNum);
    if (!catalogBody) return 'Unknown';
    const oiRaw = resolveValue(doc, extractDictEntry(catalogBody, 'OutputIntents'));
    if (!oiRaw) return 'Unknown';

    const candidates: string[] = [oiRaw];
    for (const r of parseRefArray(oiRaw)) {
        const body = getObjectBody(doc, r.objNum);
        if (body) candidates.push(body);
    }

    for (const body of candidates) {
        if (!body.includes('/GTS_PDFA1')) continue;
        const destProfile = extractDictEntry(body, 'DestOutputProfile');
        if (destProfile) {
            const m = /^\s*(\d+)\s+\d+\s+R\s*$/.exec(destProfile);
            if (m) {
                const iccDict = getObjectBody(doc, parseInt(m[1]!, 10));
                const nVal = iccDict ? extractDictEntry(iccDict, 'N')?.trim() : undefined;
                if (nVal === '1') return 'DeviceGray';
                if (nVal === '3') return 'DeviceRGB';
                if (nVal === '4') return 'DeviceCMYK';
            }
        }
        if (/CMYK/i.test(body)) return 'DeviceCMYK';
        if (/Gray/i.test(body)) return 'DeviceGray';
        if (/RGB/i.test(body)) return 'DeviceRGB';
    }
    return 'Unknown';
}
