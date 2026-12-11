/**
 * PDF string, date, WinAnsi encoding, and PNG predictor/unfilter helpers.
 * Single source of truth for WinAnsi <-> Unicode mappings shared by TTF embedding and appearance streams.
 */

/** WinAnsi (CP1252) 0x80..0x9F differences from Unicode Latin-1 (code -> Unicode code point). */
export const WIN_ANSI_EXTRA: Readonly<Record<number, number>> = {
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

/** Reverse lookup derived automatically from WIN_ANSI_EXTRA (Unicode code point -> WinAnsi byte). */
const UNICODE_TO_WIN_ANSI: ReadonlyMap<number, number> = new Map(
    Object.entries(WIN_ANSI_EXTRA).map(([byte, cp]) => [cp, Number(byte)]),
);

/**
 * Encodes a Unicode string as a PDF literal string using WinAnsi (CP1252) byte codes
 * so characters like € (U+20AC -> 0x80) and typographic quotes render properly in PDF fonts.
 */
export function encodeWinAnsiPdfLiteralString(text: string): string {
    let out = '(';
    for (const ch of text) {
        const cp = ch.codePointAt(0)!;
        let byte: number;
        if (cp <= 0x7f || (cp >= 0xa0 && cp <= 0xff)) {
            byte = cp;
        } else {
            byte = UNICODE_TO_WIN_ANSI.get(cp) ?? 0x3f; // '?' fallback
        }

        if (byte === 0x5c) out += '\\\\';
        else if (byte === 0x28) out += '\\(';
        else if (byte === 0x29) out += '\\)';
        else if (byte === 0x0d) out += '\\r';
        else if (byte === 0x0a) out += '\\n';
        else if (byte < 0x20 || byte >= 0x7f) {
            out += '\\' + byte.toString(8).padStart(3, '0');
        } else {
            out += String.fromCharCode(byte);
        }
    }
    return out + ')';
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

/**
 * Encodes a PDF text string (ISO 32000-1 §7.9.2.2) for metadata entries (/Reason, /Location, /Name, /T):
 * uses ASCII literal string when pure printable ASCII, or UTF-16BE hex string `<FEFF...>` for full Unicode.
 */
export function encodePdfTextString(text: string): string {
    let isAscii = true;
    for (let i = 0; i < text.length; i++) {
        const code = text.charCodeAt(i);
        if (code < 0x20 || code > 0x7e) {
            isAscii = false;
            break;
        }
    }
    if (isAscii) {
        return encodePdfLiteralString(text);
    }
    // UTF-16BE with BOM (FEFF)
    const buf = Buffer.alloc(2 + text.length * 2);
    buf[0] = 0xfe;
    buf[1] = 0xff;
    for (let i = 0; i < text.length; i++) {
        buf.writeUInt16BE(text.charCodeAt(i), 2 + i * 2);
    }
    return `<${buf.toString('hex').toUpperCase()}>`;
}

function decodePdfBytesToString(buf: Buffer): string {
    if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
        const chars: number[] = [];
        for (let i = 2; i + 1 < buf.length; i += 2) {
            chars.push((buf[i]! << 8) | buf[i + 1]!);
        }
        return String.fromCharCode(...chars);
    }
    return buf.toString('latin1');
}

export function decodePdfString(raw: string): string {
    const s = raw.trim();
    if (s.startsWith('<') && s.endsWith('>')) {
        const hex = s.slice(1, -1).replace(/\s+/g, '');
        const padded = hex.length % 2 === 1 ? hex + '0' : hex;
        return decodePdfBytesToString(Buffer.from(padded, 'hex'));
    }
    if (s.startsWith('(') && s.endsWith(')')) {
        const inner = s.slice(1, -1);
        const bytes: number[] = [];
        for (let i = 0; i < inner.length; i++) {
            const ch = inner[i]!;
            if (ch !== '\\') {
                bytes.push(inner.charCodeAt(i) & 0xff);
                continue;
            }
            if (i + 1 >= inner.length) break;
            const next = inner[++i]!;
            switch (next) {
                case 'n':
                    bytes.push(0x0a);
                    break;
                case 'r':
                    bytes.push(0x0d);
                    break;
                case 't':
                    bytes.push(0x09);
                    break;
                case 'b':
                    bytes.push(0x08);
                    break;
                case 'f':
                    bytes.push(0x0c);
                    break;
                case '(':
                case ')':
                case '\\':
                    bytes.push(next.charCodeAt(0));
                    break;
                case '\r':
                    if (inner[i + 1] === '\n') i++;
                    break;
                case '\n':
                    break;
                default:
                    if (next >= '0' && next <= '7') {
                        let oct = next;
                        for (let k = 0; k < 2 && i + 1 < inner.length; k++) {
                            const d = inner[i + 1]!;
                            if (d >= '0' && d <= '7') {
                                oct += d;
                                i++;
                            } else {
                                break;
                            }
                        }
                        bytes.push(parseInt(oct, 8) & 0xff);
                    } else {
                        bytes.push(next.charCodeAt(0) & 0xff);
                    }
            }
        }
        return decodePdfBytesToString(Buffer.from(bytes));
    }
    return s;
}

export function formatPdfDate(date: Date): string {
    const pad = (n: number, w = 2) => String(n).padStart(w, '0');
    const str =
        `D:${pad(date.getUTCFullYear(), 4)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}` +
        `${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
    return `(${str})`;
}

/**
 * Reverses PNG scanline filters (None, Sub, Up, Average, Paeth), used for both
 * PDF FlateDecode PNG predictors (ISO 32000-1 §7.4.4.4) and embedded PNG images.
 */
export function applyPngUnfilter(data: Buffer, rowBytes: number, bpp = 1): Buffer {
    if (!Number.isInteger(rowBytes) || rowBytes <= 0 || !Number.isInteger(bpp) || bpp <= 0) {
        throw new Error(`Invalid PNG unfilter parameters: rowBytes=${rowBytes}, bpp=${bpp}`);
    }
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
