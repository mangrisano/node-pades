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

function isPrivateOrReservedIp(ip: string): boolean {
    const lower = ip.toLowerCase();
    if (lower.startsWith('::ffff:')) {
        return isPrivateOrReservedIp(lower.slice(7));
    }
    // IPv4-compatible IPv6 (::a.b.c.d)
    if (lower.startsWith('::') && lower.includes('.')) {
        return isPrivateOrReservedIp(lower.slice(2));
    }
    if (isIP(lower) === 4) {
        const parts = lower.split('.').map(Number);
        if (parts.length !== 4) return true;
        const [a, b, c] = parts as [number, number, number, number];
        if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
        if (a === 169 && b === 254) return true;
        if (a === 172 && b >= 16 && b <= 31) return true;
        if (a === 192 && b === 168) return true;
        if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol assignments
        if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
        if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
        return false;
    }
    if (isIP(lower) === 6) {
        if (lower === '::' || lower === '::1') return true;
        if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // ULA fc00::/7
        if (lower.startsWith('100:')) return true; // Discard-Only 100::/64
        if (lower.startsWith('64:ff9b:')) return true; // NAT64 64:ff9b::/96
        if (lower.startsWith('2002:')) return true; // 6to4 2002::/16
        if (
            lower.startsWith('fe8') ||
            lower.startsWith('fe9') ||
            lower.startsWith('fea') ||
            lower.startsWith('feb') ||
            lower.startsWith('fec') ||
            lower.startsWith('fed') ||
            lower.startsWith('fee') ||
            lower.startsWith('fef')
        ) {
            return true;
        }
        if (lower.startsWith('ff')) return true;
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
