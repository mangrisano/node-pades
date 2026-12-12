import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { PadesError } from '../errors.js';

export type DnsLookupFn = (hostname: string) => Promise<Array<{ address: string }>>;

export interface SafeFetchOptions {
    method: 'GET' | 'POST';
    headers?: Record<string, string>;
    body?: Uint8Array;
    timeoutMs: number;
    maxResponseBytes: number;
    fetchFn?: typeof fetch;
    /** Optional custom DNS resolver (for deterministic offline tests or custom DNS policies) */
    lookupFn?: DnsLookupFn;
    /** When true, validates the URL against private/loopback/metadata IP ranges before connecting. */
    enforceSsrfGuard?: boolean;
    /** Override to permit private networks even when enforceSsrfGuard is true. */
    allowPrivateNetworks?: boolean;
}

function isPrivateOrReservedIpv4Octets(a: number, b: number, c: number): boolean {
    if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
    if (a === 169 && b === 254) return true; // link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
    if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    return false;
}

/**
 * Parses an IPv6 literal (including compressed `::` and dotted IPv4 tail) into 8 16-bit groups.
 */
function parseIpv6Groups(ip: string): number[] | undefined {
    let addr = ip.toLowerCase();
    const zoneIdx = addr.indexOf('%');
    if (zoneIdx !== -1) addr = addr.slice(0, zoneIdx);

    // Convert embedded IPv4 tail (e.g. ::ffff:127.0.0.1) into 2 hex groups
    const lastColon = addr.lastIndexOf(':');
    if (lastColon !== -1 && addr.slice(lastColon + 1).includes('.')) {
        const v4Parts = addr.slice(lastColon + 1).split('.').map(Number);
        if (v4Parts.length !== 4 || v4Parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
            return undefined;
        }
        const hi = ((v4Parts[0]! << 8) | v4Parts[1]!).toString(16);
        const lo = ((v4Parts[2]! << 8) | v4Parts[3]!).toString(16);
        addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
    }

    const halves = addr.split('::');
    if (halves.length > 2) return undefined;
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (halves.length === 1 ? missing !== 0 : missing < 0) return undefined;

    const full = [...left, ...new Array<string>(missing).fill('0'), ...right];
    const groups: number[] = [];
    for (const g of full) {
        if (!/^[0-9a-f]{1,4}$/.test(g)) return undefined;
        groups.push(parseInt(g, 16));
    }
    return groups;
}

function isPrivateOrReservedIp(ip: string): boolean {
    const lower = ip.toLowerCase();
    if (isIP(lower) === 4) {
        const parts = lower.split('.').map(Number);
        if (parts.length !== 4) return true;
        return isPrivateOrReservedIpv4Octets(parts[0]!, parts[1]!, parts[2]!);
    }
    if (isIP(lower) === 6) {
        const g = parseIpv6Groups(lower);
        if (!g) return true;
        const [g0, g1, g2, g3, g4, g5, g6, g7] = g as [number, number, number, number, number, number, number, number];
        // ::/96 (unspecified, loopback ::1, and IPv4-compatible ::a.b.c.d normalized to ::7f00:1)
        if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return true;
        // ::ffff:0:0/96 (IPv4-mapped IPv6 — evaluate low 32 bits as IPv4!)
        if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
            return isPrivateOrReservedIpv4Octets(g6 >> 8, g6 & 0xff, g7 >> 8);
        }
        // ::ffff:0:0:0/96 (IPv4-translated)
        if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) return true;
        // 64:ff9b::/96 & 64:ff9b:1::/48 (NAT64)
        if (g0 === 0x0064 && g1 === 0xff9b) return true;
        // 100::/64 (Discard-Only)
        if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true;
        // 2001::/32 (Teredo) & 2001:db8::/32 (Documentation)
        if (g0 === 0x2001 && (g1 === 0x0000 || g1 === 0x0db8)) return true;
        // 2002::/16 (6to4)
        if (g0 === 0x2002) return true;
        // fc00::/7 (ULA)
        if ((g0 & 0xfe00) === 0xfc00) return true;
        // fe80::/10 (link-local) & fec0::/10 (deprecated site-local)
        if ((g0 & 0xffc0) === 0xfe80 || (g0 & 0xffc0) === 0xfec0) return true;
        // ff00::/8 (multicast)
        if ((g0 & 0xff00) === 0xff00) return true;
        return false;
    }
    return true;
}

/**
 * Validates that a URL uses http(s) and, unless `allowPrivateNetworks` is true,
 * does not target localhost or private/link-local/reserved IP ranges (SSRF guard).
 */
export async function assertSafeHttpUrl(
    rawUrl: string,
    allowPrivateNetworks = false,
    lookupFn?: DnsLookupFn,
): Promise<URL> {
    let parsed: URL;
    try {
        parsed = new URL(rawUrl);
    } catch {
        throw new PadesError(`Invalid revocation URL: ${rawUrl}`, { code: 'SSRF_BLOCKED' });
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new PadesError(`Disallowed revocation URL scheme "${parsed.protocol}"`, {
            code: 'SSRF_BLOCKED',
        });
    }
    if (allowPrivateNetworks) {
        return parsed;
    }
    const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (
        hostname === 'localhost' ||
        hostname.endsWith('.localhost') ||
        hostname.endsWith('.local') ||
        hostname.endsWith('.internal')
    ) {
        throw new PadesError(`Blocked private/local revocation host "${hostname}"`, {
            code: 'SSRF_BLOCKED',
        });
    }
    if (isIP(hostname) !== 0) {
        if (isPrivateOrReservedIp(hostname)) {
            throw new PadesError(`Blocked private/reserved IP address "${hostname}"`, {
                code: 'SSRF_BLOCKED',
            });
        }
        return parsed;
    }
    const records = lookupFn
        ? await lookupFn(hostname)
        : await lookup(hostname, { all: true });
    if (records.length === 0) {
        throw new PadesError(`Could not resolve revocation host "${hostname}"`, {
            code: 'REVOCATION_HTTP_ERROR',
            retryable: true,
        });
    }
    for (const rec of records) {
        if (isPrivateOrReservedIp(rec.address)) {
            throw new PadesError(
                `Revocation host "${hostname}" resolved to private/reserved IP "${rec.address}"`,
                { code: 'SSRF_BLOCKED' },
            );
        }
    }
    return parsed;
}

/**
 * Streams an HTTP response body into a Buffer while enforcing a strict byte ceiling.
 */
export async function readResponseBodyWithLimit(response: Response, maxBytes: number): Promise<Buffer> {
    const contentLengthHeader = response.headers.get('content-length');
    if (contentLengthHeader) {
        const declared = Number(contentLengthHeader);
        if (Number.isFinite(declared) && declared > maxBytes) {
            throw new PadesError(
                `HTTP response exceeds maximum allowed size (${declared} > ${maxBytes} bytes)`,
                { code: 'RESPONSE_TOO_LARGE' },
            );
        }
    }
    if (!response.body) {
        const buf = Buffer.from(await response.arrayBuffer());
        if (buf.length > maxBytes) {
            throw new PadesError(
                `HTTP response exceeds maximum allowed size (${buf.length} > ${maxBytes} bytes)`,
                { code: 'RESPONSE_TOO_LARGE' },
            );
        }
        return buf;
    }

    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (value) {
                total += value.byteLength;
                if (total > maxBytes) {
                    await reader.cancel().catch(() => {});
                    throw new PadesError(
                        `HTTP response exceeds maximum allowed size (${maxBytes} bytes)`,
                        { code: 'RESPONSE_TOO_LARGE' },
                    );
                }
                chunks.push(value);
            }
        }
    } finally {
        reader.releaseLock();
    }
    return Buffer.concat(chunks);
}

const MAX_REDIRECTS = 5;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/**
 * Performs an HTTP request with end-to-end timeout (covering headers + body read),
 * manual redirect handling with per-hop SSRF validation, and bounded response buffering.
 */
export async function fetchBytesWithPolicy(
    url: string,
    options: SafeFetchOptions,
): Promise<{ status: number; statusText: string; ok: boolean; body?: Buffer }> {
    const fetchFn = options.fetchFn ?? fetch;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.timeoutMs);

    try {
        let currentUrl = url;
        let currentMethod = options.method;
        let currentBody = options.body;
        let currentHeaders = options.headers ? { ...options.headers } : undefined;

        for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
            // Enforce SSRF guard on initial hop when requested, and ALWAYS on redirect hops (M6)
            if (options.enforceSsrfGuard || hop > 0) {
                await assertSafeHttpUrl(
                    currentUrl,
                    options.allowPrivateNetworks ?? false,
                    options.lookupFn,
                );
            }

            const response = await fetchFn(currentUrl, {
                method: currentMethod,
                headers: currentHeaders,
                body: currentMethod === 'GET' ? undefined : currentBody,
                redirect: 'manual',
                signal: controller.signal,
            });

            if (REDIRECT_STATUSES.has(response.status)) {
                await response.body?.cancel().catch(() => {});
                const location = response.headers.get('location');
                if (!location || hop === MAX_REDIRECTS) {
                    return { status: response.status, statusText: response.statusText, ok: false };
                }
                const prevParsed = new URL(currentUrl);
                const nextParsed = new URL(location, currentUrl);
                // Block HTTPS -> HTTP downgrade on redirects (M6)
                if (prevParsed.protocol === 'https:' && nextParsed.protocol === 'http:') {
                    throw new PadesError(
                        `Refused insecure HTTPS-to-HTTP redirect from "${prevParsed.origin}" to "${nextParsed.origin}"`,
                        { code: 'SSRF_BLOCKED' },
                    );
                }
                // Strip sensitive Authorization header on cross-origin redirect (M6)
                if (prevParsed.origin !== nextParsed.origin && currentHeaders) {
                    for (const key of Object.keys(currentHeaders)) {
                        if (key.toLowerCase() === 'authorization') {
                            delete currentHeaders[key];
                        }
                    }
                }
                currentUrl = nextParsed.toString();
                if (response.status === 303 || ((response.status === 301 || response.status === 302) && currentMethod === 'POST')) {
                    currentMethod = 'GET';
                    currentBody = undefined;
                }
                continue;
            }

            if (!response.ok) {
                return { status: response.status, statusText: response.statusText, ok: false };
            }
            const body = await readResponseBodyWithLimit(response, options.maxResponseBytes);
            return { status: response.status, statusText: response.statusText, ok: true, body };
        }

        return { status: 310, statusText: 'Too Many Redirects', ok: false };
    } finally {
        clearTimeout(timer);
    }
}
