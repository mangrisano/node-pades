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

function scanDictEntries(dictText: string): Array<[string, string]> {
    const entries: Array<[string, string]> = [];
    const start = dictText.indexOf('<<');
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
        const keyName = dictText.slice(nameStart, i);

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
    const regex = /[+-]?(?:\d+\.?\d*|\.\d+)/g;
    let m: RegExpExecArray | null;
    while ((m = regex.exec(inner)) !== null) {
        nums.push(Number(m[0]));
    }
    return nums;
}
