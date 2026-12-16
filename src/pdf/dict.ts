/**
 * PDF dictionary, array, and indirect reference parsing and manipulation helpers.
 */

export interface PdfRef {
    objNum: number;
    genNum: number;
}

export interface DictEntrySpan {
    keyStart: number;
    valStart: number;
    valEnd: number;
}

export function readBalancedDict(text: string, startIndex: number): string {
    let depth = 0;
    let i = startIndex;
    while (i < text.length) {
        const ch = text[i]!;
        if (ch === '%') {
            while (i < text.length && text[i] !== '\n' && text[i] !== '\r') i++;
            continue;
        }
        if (ch === '(') {
            i = skipPdfString(text, i);
            continue;
        }
        if (ch === '<' && text[i + 1] === '<') {
            depth++;
            i += 2;
            continue;
        }
        // Skip hex string <...> so its closing '>' is never paired with a dictionary's '>>'
        if (ch === '<') {
            const close = text.indexOf('>', i + 1);
            if (close === -1) return text.slice(startIndex);
            i = close + 1;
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
 * Parses all top-level key/value entries of a PDF dictionary `<< ... >>` into a Map.
 */
export function parseDictEntries(dictText: string): Map<string, string> {
    const entries = new Map<string, string>();
    for (const [k, v] of scanDictEntries(dictText)) {
        entries.set(k, v);
    }
    return entries;
}

/**
 * Returns true if a PDF dictionary contains duplicate top-level keys (differential parsing risk).
 */
export function hasDuplicateDictKeys(dictText: string): boolean {
    const seen = new Set<string>();
    for (const [k] of scanDictEntries(dictText)) {
        if (seen.has(k)) return true;
        seen.add(k);
    }
    return false;
}

/**
 * Decodes ISO 32000-1 §7.3.5 `#XX` hex escapes in a PDF Name token (with or without leading `/`).
 */
export function decodePdfName(rawName: string): string {
    if (!rawName.includes('#')) return rawName;
    return rawName.replace(/#([0-9A-Fa-f]{2})/g, (_, hex: string) =>
        String.fromCharCode(parseInt(hex, 16)),
    );
}

/**
 * Finds the opening `<<` of a PDF dictionary while skipping leading whitespace and PDF comments (`% ...`).
 * Prevents differential parsing bypasses where a comment line contains a decoy `% << ... >>`.
 */
export function findDictStart(text: string, fromIndex = 0): number {
    const i = skipWhitespaceAndComments(text, fromIndex);
    if (text[i] === '<' && text[i + 1] === '<') {
        return i;
    }
    return -1;
}

export function isPdfNull(text: string): boolean {
    const start = skipWhitespaceAndComments(text, 0);
    return text.startsWith('null', start) && skipWhitespaceAndComments(text, start + 4) === text.length;
}

function scanDictEntries(dictText: string): Array<[string, string]> {
    const entries: Array<[string, string]> = [];
    const start = findDictStart(dictText);
    if (start === -1) return entries;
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

        i++; // skip '/'
        const nameStart = i;
        while (i < len && !isPdfDelimiter(dictText[i]!)) {
            i++;
        }
        const keyName = decodePdfName(dictText.slice(nameStart, i));

        const valStart = skipWhitespaceAndComments(dictText, i);
        const valEnd = readPdfValueEnd(dictText, valStart);
        entries.push([keyName, dictText.slice(valStart, valEnd).trim()]);
        i = valEnd;
    }
    return entries;
}

/**
 * Finds the exact start/end character offsets of a top-level entry value in a PDF dictionary.
 */
export function findDictEntrySpan(dictText: string, targetKey: string): DictEntrySpan | undefined {
    const start = findDictStart(dictText);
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
        const keyName = decodePdfName(dictText.slice(nameStart, i));

        const valStart = skipWhitespaceAndComments(dictText, i);
        const valEnd = readPdfValueEnd(dictText, valStart);
        if (keyName === targetKey) {
            return { keyStart, valStart, valEnd };
        }
        i = valEnd;
    }
    return undefined;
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
    const start = findDictStart(trimmed);
    if (start === -1) {
        throw new Error('Expected PDF dictionary starting with <<');
    }
    const dict = readBalancedDict(trimmed, start);
    const span = findDictEntrySpan(dict, key);
    if (span) {
        return dict.slice(0, span.valStart) + ' ' + value + dict.slice(span.valEnd);
    }
    return dict.slice(0, dict.length - 2).trimEnd() + `\n/${key} ${value}\n>>`;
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
            const c = text[i]!;
            if (c === '%') {
                while (i < text.length && text[i] !== '\n' && text[i] !== '\r') i++;
                continue;
            }
            if (c === '(') {
                i = skipPdfString(text, i);
                continue;
            }
            if (c === '<' && text[i + 1] === '<') {
                const dict = readBalancedDict(text, i);
                i += dict.length;
                continue;
            }
            if (c === '<' && text[i + 1] !== '<') {
                const close = text.indexOf('>', i + 1);
                if (close === -1) return text.length;
                i = close + 1;
                continue;
            }
            if (c === '[') depth++;
            else if (c === ']') {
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

function stripPdfComments(text: string): string {
    if (!text.includes('%')) return text;
    let out = '';
    let i = 0;
    while (i < text.length) {
        if (text[i] === '%') {
            while (i < text.length && text[i] !== '\n' && text[i] !== '\r') i++;
            out += ' ';
            continue;
        }
        out += text[i++]!;
    }
    return out;
}

export function parseRef(value: string): PdfRef | undefined {
    const cleaned = stripPdfComments(value);
    const m = /^[\0\t\n\f\r ]*(\d+)[\0\t\n\f\r ]+(\d+)[\0\t\n\f\r ]+R[\0\t\n\f\r ]*$/.exec(cleaned);
    if (!m) return undefined;
    return { objNum: parseInt(m[1]!, 10), genNum: parseInt(m[2]!, 10) };
}

/**
 * Parses indirect references (`N G R`) from a PDF array or dictionary value,
 * properly skipping PDF comments (`% ...`), literal strings (`(...)`), and hex strings (`<...>`).
 */
export function parseRefArray(value: string): PdfRef[] {
    const refs: PdfRef[] = [];
    let i = skipWhitespaceAndComments(value, 0);
    if (value[i] === '[') i++;
    const len = value.length;

    while (i < len) {
        i = skipWhitespaceAndComments(value, i);
        if (i >= len || value[i] === ']') break;
        const ch = value[i]!;
        if (ch === '(') {
            i = skipPdfString(value, i);
            continue;
        }
        if (ch === '<' && value[i + 1] === '<') {
            // Walk inside nested dicts only when caller passes a dict (e.g. VRI dict)
            i += 2;
            continue;
        }
        if (ch === '>' && value[i + 1] === '>') {
            i += 2;
            continue;
        }
        if (ch === '<') {
            const close = value.indexOf('>', i + 1);
            if (close === -1) break;
            i = close + 1;
            continue;
        }
        const tokenEnd = readPdfValueEnd(value, i);
        if (tokenEnd <= i) {
            i++;
            continue;
        }
        const token = value.slice(i, tokenEnd);
        const ref = parseRef(token);
        if (ref) {
            refs.push(ref);
        }
        i = tokenEnd;
    }
    return refs;
}

export function parseNumberArray(value: string): number[] {
    const cleaned = stripPdfComments(value).trim().replace(/^\[/, '').replace(/\]$/, '');
    const nums: number[] = [];
    const regex = /[+-]?(?:\d+\.?\d*|\.\d+)/g;
    let m: RegExpExecArray | null;
    while ((m = regex.exec(cleaned)) !== null) {
        nums.push(Number(m[0]));
    }
    return nums;
}
