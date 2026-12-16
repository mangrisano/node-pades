/**
 * Minimal, strict ASN.1 DER encoder and DER/BER decoder.
 * Supports canonical DER SET sorting (X.690 §11.6) and BER indefinite-length
 * decoding for compatibility with real-world TSA/CMS tokens.
 */

export const TAG = {
    BOOLEAN: 0x01,
    INTEGER: 0x02,
    BIT_STRING: 0x03,
    OCTET_STRING: 0x04,
    NULL: 0x05,
    OID: 0x06,
    ENUMERATED: 0x0a,
    UTF8_STRING: 0x0c,
    PRINTABLE_STRING: 0x13,
    IA5_STRING: 0x16,
    UTC_TIME: 0x17,
    GENERALIZED_TIME: 0x18,
    SEQUENCE: 0x30,
    SET: 0x31,
} as const;

export interface DerNode {
    tag: number;
    tagClass: number; // 0=universal, 1=application, 2=context, 3=private
    constructed: boolean;
    tagNumber: number;
    start: number;
    end: number;
    headerLength: number;
    contentLength: number;
    bytes: Buffer;
    content: Buffer;
    children: DerNode[];
}

export function encodeLength(length: number): Buffer {
    if (length < 0x80) {
        return Buffer.from([length]);
    }
    const bytes: number[] = [];
    let remaining = length;
    while (remaining > 0) {
        bytes.unshift(remaining & 0xff);
        remaining = Math.floor(remaining / 256);
    }
    return Buffer.from([0x80 | bytes.length, ...bytes]);
}

export function encodeTlv(tag: number, content: Buffer): Buffer {
    return Buffer.concat([Buffer.from([tag]), encodeLength(content.length), content]);
}

export function encodeSequence(items: Buffer[]): Buffer {
    return encodeTlv(TAG.SEQUENCE, Buffer.concat(items));
}

export function encodeSet(items: Buffer[], sortDer = true): Buffer {
    const ordered = sortDer ? [...items].sort((a, b) => Buffer.compare(a, b)) : items;
    return encodeTlv(TAG.SET, Buffer.concat(ordered));
}

export function encodeContext(tagNumber: number, content: Buffer, constructed = true): Buffer {
    const tag = (constructed ? 0xa0 : 0x80) | (tagNumber & 0x1f);
    return encodeTlv(tag, content);
}

export function encodeBoolean(value: boolean): Buffer {
    return encodeTlv(TAG.BOOLEAN, Buffer.from([value ? 0xff : 0x00]));
}

export function encodeNull(): Buffer {
    return Buffer.from([TAG.NULL, 0x00]);
}

export function encodeInteger(value: number | bigint | Buffer): Buffer {
    let buf: Buffer;
    if (Buffer.isBuffer(value)) {
        buf = value;
    } else {
        let n = typeof value === 'bigint' ? value : BigInt(value);
        if (n === 0n) {
            buf = Buffer.from([0]);
        } else if (n > 0n) {
            let hex = n.toString(16);
            if (hex.length % 2 !== 0) hex = '0' + hex;
            buf = Buffer.from(hex, 'hex');
        } else {
            throw new Error('Negative integer encoding is not supported');
        }
    }
    // Strip redundant leading zero bytes while preserving sign bit
    let start = 0;
    while (start < buf.length - 1 && buf[start] === 0 && (buf[start + 1]! & 0x80) === 0) {
        start++;
    }
    buf = buf.subarray(start);
    if (buf.length === 0) {
        buf = Buffer.from([0]);
    } else if ((buf[0]! & 0x80) !== 0) {
        buf = Buffer.concat([Buffer.from([0x00]), buf]);
    }
    return encodeTlv(TAG.INTEGER, buf);
}

export function encodeOctetString(data: Buffer): Buffer {
    return encodeTlv(TAG.OCTET_STRING, data);
}

export function encodeBitString(data: Buffer, unusedBits = 0): Buffer {
    return encodeTlv(TAG.BIT_STRING, Buffer.concat([Buffer.from([unusedBits]), data]));
}

function pushBase128(out: number[], value: number): void {
    if (value === 0) {
        out.push(0);
        return;
    }
    const stack: number[] = [];
    let val = value;
    while (val > 0) {
        stack.push(val & 0x7f);
        val = Math.floor(val / 128);
    }
    for (let j = stack.length - 1; j >= 0; j--) {
        out.push(j === 0 ? stack[j]! : stack[j]! | 0x80);
    }
}

export function encodeOid(oid: string): Buffer {
    const parts = oid.split('.').map((p) => {
        const n = Number(p);
        if (!Number.isInteger(n) || n < 0) {
            throw new Error(`Invalid OID component "${p}" in "${oid}"`);
        }
        return n;
    });
    if (parts.length < 2) {
        throw new Error(`Invalid OID "${oid}"`);
    }
    if (parts[0]! > 2 || (parts[0]! < 2 && parts[1]! >= 40)) {
        throw new Error(`Invalid OID root/second arc in "${oid}"`);
    }
    const out: number[] = [];
    pushBase128(out, parts[0]! * 40 + parts[1]!);
    for (let i = 2; i < parts.length; i++) {
        pushBase128(out, parts[i]!);
    }
    return encodeTlv(TAG.OID, Buffer.from(out));
}

export function encodeUtf8String(text: string): Buffer {
    return encodeTlv(TAG.UTF8_STRING, Buffer.from(text, 'utf8'));
}

export function encodeGeneralizedTime(date: Date): Buffer {
    const pad = (n: number, w = 2) => String(n).padStart(w, '0');
    const str =
        pad(date.getUTCFullYear(), 4) +
        pad(date.getUTCMonth() + 1) +
        pad(date.getUTCDate()) +
        pad(date.getUTCHours()) +
        pad(date.getUTCMinutes()) +
        pad(date.getUTCSeconds()) +
        'Z';
    return encodeTlv(TAG.GENERALIZED_TIME, Buffer.from(str, 'ascii'));
}

export function encodeAlgorithmIdentifier(oid: string, params?: Buffer | null): Buffer {
    const items = [encodeOid(oid)];
    if (params === undefined) {
        items.push(encodeNull());
    } else if (params !== null) {
        items.push(params);
    }
    return encodeSequence(items);
}

const MAX_ASN1_DEPTH = 64;

export function decodeDer(buf: Buffer, offset = 0, limit = buf.length, depth = 0): DerNode {
    if (depth > MAX_ASN1_DEPTH) {
        throw new Error(`ASN.1 maximum nesting depth (${MAX_ASN1_DEPTH}) exceeded`);
    }
    if (offset >= limit) {
        throw new Error(`ASN.1 decode out of bounds at offset ${offset}`);
    }

    const start = offset;
    const firstByte = buf[offset++]!;
    const tagClass = (firstByte >> 6) & 0x03;
    const constructed = (firstByte & 0x20) !== 0;
    let tagNumber = firstByte & 0x1f;

    if (tagNumber === 0x1f) {
        tagNumber = 0;
        let b: number;
        let count = 0;
        do {
            if (offset >= limit) throw new Error('ASN.1 truncated high-tag-number');
            b = buf[offset++]!;
            if (count === 0 && b === 0x80) {
                throw new Error('ASN.1 non-minimal high-tag-number encoding');
            }
            if (++count > 4) {
                throw new Error('ASN.1 high-tag-number exceeds maximum supported width');
            }
            tagNumber = tagNumber * 128 + (b & 0x7f);
        } while ((b & 0x80) !== 0);
    }

    if (offset >= limit) {
        throw new Error('ASN.1 truncated length');
    }

    const lenByte = buf[offset++]!;
    let contentLength: number;
    let indefinite = false;

    if (lenByte === 0x80) {
        if (!constructed) {
            throw new Error('ASN.1 indefinite length on primitive tag');
        }
        indefinite = true;
        contentLength = 0;
    } else if ((lenByte & 0x80) === 0) {
        contentLength = lenByte;
    } else {
        const numOctets = lenByte & 0x7f;
        if (numOctets === 0 || numOctets > 6 || offset + numOctets > limit) {
            throw new Error(`ASN.1 invalid length octet count ${numOctets}`);
        }
        contentLength = 0;
        for (let i = 0; i < numOctets; i++) {
            contentLength = contentLength * 256 + buf[offset++]!;
        }
    }

    const headerLength = offset - start;
    const children: DerNode[] = [];
    let contentStart = offset;
    let contentEnd: number;
    let end: number;

    if (indefinite) {
        let cursor = contentStart;
        while (cursor < limit) {
            if (cursor + 1 < limit && buf[cursor] === 0x00 && buf[cursor + 1] === 0x00) {
                contentEnd = cursor;
                end = cursor + 2;
                contentLength = contentEnd - contentStart;
                return {
                    tag: firstByte,
                    tagClass,
                    constructed,
                    tagNumber,
                    start,
                    end,
                    headerLength,
                    contentLength,
                    bytes: buf.subarray(start, end),
                    content: buf.subarray(contentStart, contentEnd),
                    children,
                };
            }
            const child = decodeDer(buf, cursor, limit, depth + 1);
            children.push(child);
            cursor = child.end;
        }
        throw new Error('ASN.1 missing EOC for indefinite length');
    } else {
        contentEnd = contentStart + contentLength;
        end = contentEnd;
        if (contentEnd > limit) {
            throw new Error(`ASN.1 content overflows buffer (${contentEnd} > ${limit})`);
        }
        if (constructed) {
            let cursor = contentStart;
            while (cursor < contentEnd) {
                const child = decodeDer(buf, cursor, contentEnd, depth + 1);
                children.push(child);
                cursor = child.end;
            }
        }
    }

    return {
        tag: firstByte,
        tagClass,
        constructed,
        tagNumber,
        start,
        end,
        headerLength,
        contentLength,
        bytes: buf.subarray(start, end),
        content: buf.subarray(contentStart, contentEnd),
        children,
    };
}

export function decodeOid(node: DerNode): string {
    const b = node.content;
    if (b.length === 0) throw new Error('Empty OID');
    const subids: number[] = [];
    let val = 0;
    let inSubid = false;
    for (let i = 0; i < b.length; i++) {
        const octet = b[i]!;
        val = val * 128 + (octet & 0x7f);
        inSubid = true;
        if ((octet & 0x80) === 0) {
            subids.push(val);
            val = 0;
            inSubid = false;
        }
    }
    if (inSubid || subids.length === 0) {
        throw new Error('Truncated OID encoding');
    }
    const first = subids[0]!;
    const arc0 = first < 40 ? 0 : first < 80 ? 1 : 2;
    const arc1 = first - arc0 * 40;
    return [arc0, arc1, ...subids.slice(1)].join('.');
}

export function decodeIntegerBigInt(node: DerNode): bigint {
    if (node.content.length === 0) return 0n;
    const unsigned = BigInt('0x' + node.content.toString('hex'));
    // Handle two's complement negative ASN.1 INTEGER
    if ((node.content[0]! & 0x80) !== 0) {
        return unsigned - (1n << BigInt(node.content.length * 8));
    }
    return unsigned;
}

export function decodeBitString(node: DerNode): Buffer {
    if (node.content.length === 0) return Buffer.alloc(0);
    // First byte is number of unused bits
    return node.content.subarray(1);
}

export function decodeOctetString(node: DerNode): Buffer {
    if (!node.constructed) {
        return node.content;
    }
    return Buffer.concat(node.children.map((c) => decodeOctetString(c)));
}

function parseTimezoneOffsetMs(tz: string): number {
    if (tz === 'Z') return 0;
    const sign = tz[0] === '+' ? 1 : -1;
    const hours = Number(tz.slice(1, 3));
    const minutes = Number(tz.slice(3, 5));
    // RFC: local time = UTC + offset => UTC = local - offset
    return -sign * (hours * 60 + minutes) * 60_000;
}

export function subMillisDigits(node: DerNode): string | undefined {
    return /\.(\d+)/.exec(node.content.toString('ascii'))?.[1]?.slice(3);
}

export function decodeTime(node: DerNode): Date {
    const str = node.content.toString('ascii');
    if (node.tag === TAG.UTC_TIME) {
        // YYMMDDHHMM[SS](Z|±HHMM)
        const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(Z|[+-]\d{4})$/.exec(str);
        if (!m) throw new Error(`Invalid UTCTime: ${str}`);
        const yy = Number(m[1]);
        const year = yy >= 50 ? 1900 + yy : 2000 + yy;
        const utcMs = Date.UTC(
            year,
            Number(m[2]) - 1,
            Number(m[3]),
            Number(m[4]),
            Number(m[5]),
            Number(m[6] ?? '0'),
        );
        return new Date(utcMs + parseTimezoneOffsetMs(m[7]!));
    }
    if (node.tag === TAG.GENERALIZED_TIME) {
        // YYYYMMDDHHMMSS[.fff](Z|±HHMM)
        const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?(Z|[+-]\d{4})$/.exec(str);
        if (!m) throw new Error(`Invalid GeneralizedTime: ${str}`);
        const ms = m[7] ? Number(m[7].padEnd(3, '0').slice(0, 3)) : 0;
        const utcMs = Date.UTC(
            Number(m[1]),
            Number(m[2]) - 1,
            Number(m[3]),
            Number(m[4]),
            Number(m[5]),
            Number(m[6]),
            ms,
        );
        return new Date(utcMs + parseTimezoneOffsetMs(m[8]!));
    }
    throw new Error(`Unexpected time tag: 0x${node.tag.toString(16)}`);
}
