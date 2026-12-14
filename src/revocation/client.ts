import { createHash, randomBytes } from 'node:crypto';
import {
    TAG,
    decodeDer,
    decodeIntegerBigInt,
    encodeAlgorithmIdentifier,
    encodeContext,
    encodeOctetString,
    encodeOid,
    encodeSequence,
} from '../asn1/der.js';
import { OID, hashNameToOid } from '../asn1/oids.js';
import { parseCertificate, pemToDer, type ParsedCertificate } from '../asn1/x509.js';
import { PadesError } from '../errors.js';
import { assertSafeHttpUrl, fetchBytesWithPolicy, type DnsLookupFn } from '../http/client.js';
import type { RevocationProvider, ValidationDataBundle } from '../pades/types.js';
import { verifyCrlForCertificate, verifyOcspForCertificate } from './verify.js';

const DEFAULT_MAX_OCSP_BYTES = 1024 * 1024; // 1 MiB
const DEFAULT_MAX_CRL_BYTES = 10 * 1024 * 1024; // 10 MiB
const MAX_URLS_PER_CERT = 4;
const MAX_TOTAL_HTTP_REQUESTS = 20;

export { assertSafeHttpUrl as assertSafeRevocationUrl };

export type OcspCertIdHashAlgorithm = 'sha1' | 'sha256' | 'sha384' | 'sha512';

export interface BuildOcspRequestOptions {
    /** Hash algorithm for CertID issuerNameHash and issuerKeyHash (default: 'sha1' for broadest compatibility) */
    hashAlgorithm?: OcspCertIdHashAlgorithm;
    /** Optional RFC 6960 / RFC 8954 OCSP Nonce bytes (1..32 bytes) */
    nonce?: Buffer;
}

/**
 * Builds an RFC 6960 OCSPRequest DER for a subject certificate and its issuer certificate.
 */
export function buildOcspRequest(
    subjectCert: ParsedCertificate,
    issuerCert: ParsedCertificate,
    options?: BuildOcspRequestOptions,
): Buffer {
    // RFC 6960 §4.1.1: CertID defaults to SHA-1 for broadest responder compatibility; SHA-256/384/512 supported via options
    const alg: OcspCertIdHashAlgorithm = options?.hashAlgorithm ?? 'sha1';
    const hashAlg =
        alg === 'sha1'
            ? encodeAlgorithmIdentifier(OID.SHA1)
            : encodeAlgorithmIdentifier(hashNameToOid(alg), null);
    const issuerNameHash = createHash(alg).update(issuerCert.subjectDer).digest();
    const issuerKeyHash = createHash(alg).update(issuerCert.subjectPublicKeyBytes).digest();

    const certId = encodeSequence([
        hashAlg,
        encodeOctetString(issuerNameHash),
        encodeOctetString(issuerKeyHash),
        subjectCert.serialNumberDer,
    ]);

    const singleRequest = encodeSequence([certId]);
    const requestList = encodeSequence([singleRequest]);
    const tbsFields: Buffer[] = [requestList];
    if (options?.nonce !== undefined) {
        // RFC 8954 §2.1: Nonce MUST be between 1 and 32 octets
        if (options.nonce.length < 1 || options.nonce.length > 32) {
            throw new PadesError(
                `OCSP nonce length must be between 1 and 32 bytes per RFC 8954 §2.1 (got ${options.nonce.length})`,
                { code: 'CONFIGURATION_ERROR' },
            );
        }
        // RFC 8954 §2.1: Nonce ::= OCTET STRING wrapped in Extension.extnValue OCTET STRING
        const nonceExt = encodeSequence([
            encodeOid(OID.OCSP_NONCE),
            encodeOctetString(encodeOctetString(options.nonce)),
        ]);
        tbsFields.push(encodeContext(2, encodeSequence([nonceExt]), true));
    }
    const tbsRequest = encodeSequence(tbsFields);
    return encodeSequence([tbsRequest]);
}

/**
 * Validates that an OCSPResponse DER has responseStatus == 0 (successful).
 */
export function isOcspResponseSuccessful(respDer: Buffer): boolean {
    try {
        const root = decodeDer(respDer);
        if (root.tag !== TAG.SEQUENCE || root.children.length < 1) return false;
        const statusNode = root.children[0]!;
        return Number(decodeIntegerBigInt(statusNode)) === 0;
    } catch {
        return false;
    }
}

function isValidDerSequence(buf: Buffer): boolean {
    try {
        const node = decodeDer(buf);
        return node.tag === TAG.SEQUENCE && node.children.length >= 3;
    } catch {
        return false;
    }
}

export interface HttpRevocationProviderOptions {
    /** HTTP request timeout in ms (default: 10000) */
    timeoutMs?: number;
    /** Optional custom fetch implementation */
    fetchFn?: typeof fetch;
    /** Optional custom DNS resolver (for deterministic offline tests without disabling SSRF guard) */
    lookupFn?: DnsLookupFn;
    /**
     * Allow fetching OCSP/CRL/AIA URLs that resolve to private/loopback IP ranges.
     * Defaults to false (blocks SSRF against internal networks and cloud metadata endpoints).
     */
    allowPrivateNetworks?: boolean;
    /** Maximum allowed OCSP/AIA response body size in bytes (default: 1 MiB) */
    maxOcspResponseBytes?: number;
    /** Maximum allowed CRL response body size in bytes (default: 10 MiB) */
    maxCrlResponseBytes?: number;
    /** Hash algorithm for OCSP CertID (default: 'sha1' for broadest responder compatibility) */
    ocspHashAlgorithm?: OcspCertIdHashAlgorithm;
    /** When true, includes a 16-byte RFC 8954 OCSP Nonce in requests and rejects mismatched response nonces */
    includeOcspNonce?: boolean;
    /**
     * When true, requires the OCSP responder to echo the request nonce (prevents replay downgrade on HTTP OCSP).
     * Automatically enables `includeOcspNonce`. Defaults to false for compatibility with responders that omit nonces.
     */
    requireOcspNonce?: boolean;
}

/**
 * Built-in HTTP RevocationProvider that queries OCSP (via AIA) and downloads CRLs (via CDP)
 * for all certificates in a chain to build a PAdES B-LT /DSS ValidationDataBundle.
 */
export class HttpRevocationProvider implements RevocationProvider {
    private readonly timeoutMs: number;
    private readonly fetchFn: typeof fetch;
    private readonly lookupFn?: DnsLookupFn;
    private readonly allowPrivateNetworks: boolean;
    private readonly maxOcspResponseBytes: number;
    private readonly maxCrlResponseBytes: number;
    private readonly ocspHashAlgorithm: OcspCertIdHashAlgorithm;
    private readonly includeOcspNonce: boolean;
    private readonly requireOcspNonce: boolean;

    constructor(options?: HttpRevocationProviderOptions) {
        this.timeoutMs = options?.timeoutMs ?? 10000;
        this.fetchFn = options?.fetchFn ?? fetch;
        this.lookupFn = options?.lookupFn;
        this.allowPrivateNetworks = options?.allowPrivateNetworks ?? false;
        this.maxOcspResponseBytes = options?.maxOcspResponseBytes ?? DEFAULT_MAX_OCSP_BYTES;
        this.maxCrlResponseBytes = options?.maxCrlResponseBytes ?? DEFAULT_MAX_CRL_BYTES;
        this.ocspHashAlgorithm = options?.ocspHashAlgorithm ?? 'sha1';
        if (options?.requireOcspNonce && options?.includeOcspNonce === false) {
            throw new PadesError(
                'Conflicting OCSP options: requireOcspNonce=true cannot be combined with includeOcspNonce=false',
                { code: 'CONFIGURATION_ERROR' },
            );
        }
        this.requireOcspNonce = options?.requireOcspNonce ?? false;
        this.includeOcspNonce = Boolean(options?.includeOcspNonce || this.requireOcspNonce);
    }

    async collectValidationData(certificatesDer: Buffer[]): Promise<ValidationDataBundle> {
        const certMap = new Map<string, ParsedCertificate>();
        for (const der of certificatesDer) {
            const parsed = parseCertificate(der);
            certMap.set(parsed.fingerprint256, parsed);
        }

        const budget = { remaining: MAX_TOTAL_HTTP_REQUESTS };

        // 0. Follow AIA caIssuers URLs (RFC 5280 §4.2.2.1) to complete missing intermediate certs
        await this.fetchMissingCaIssuers(certMap, budget);

        const ocsps: Buffer[] = [];
        const crls: Buffer[] = [];
        const fetchedCrlUrls = new Set<string>();
        const processedCerts = new Set<string>();

        // Queue allows adding delegated OCSP responder certs that lack id-pkix-ocsp-nocheck (ETSI EN 319 142-1 B-LT)
        const queue: ParsedCertificate[] = [...certMap.values()];

        while (queue.length > 0) {
            const cert = queue.shift()!;
            if (processedCerts.has(cert.fingerprint256)) continue;
            processedCerts.add(cert.fingerprint256);

            // Skip self-signed root certificates
            if (cert.subjectDer.equals(cert.issuerDer)) {
                continue;
            }

            const allKnownCerts = [...certMap.values()];
            // Find cryptographically verified issuer in the chain (safe under CA key rollover)
            const issuer = allKnownCerts.find(
                (candidate) =>
                    candidate.fingerprint256 !== cert.fingerprint256 &&
                    cert.x509.checkIssued(candidate.x509) &&
                    cert.x509.verify(candidate.x509.publicKey),
            );

            // 1. Try OCSP if issuer is known and AIA has OCSP URLs
            let gotOcsp = false;
            if (issuer && cert.ocspUrls.length > 0) {
                const nonce = this.includeOcspNonce ? randomBytes(16) : undefined;
                const ocspReq = buildOcspRequest(cert, issuer, {
                    hashAlgorithm: this.ocspHashAlgorithm,
                    nonce,
                });
                for (const url of cert.ocspUrls.slice(0, MAX_URLS_PER_CERT)) {
                    if (budget.remaining <= 0) break;
                    budget.remaining--;
                    try {
                        const respDer = await this.fetchBytesSafely(
                            url,
                            {
                                method: 'POST',
                                headers: {
                                    'Content-Type': 'application/ocsp-request',
                                    Accept: 'application/ocsp-response',
                                },
                                body: new Uint8Array(ocspReq),
                            },
                            this.maxOcspResponseBytes,
                        );
                        if (respDer && isOcspResponseSuccessful(respDer)) {
                            const verified = verifyOcspForCertificate(respDer, cert, issuer, {
                                expectedNonce: nonce,
                                requireNonce: this.requireOcspNonce,
                            });
                            // Only accept definitive OCSP status ('good' or 'revoked'); fall back to CRL on 'unknown' (B5)
                            if (verified?.signatureValid && verified.status !== 'unknown') {
                                ocsps.push(respDer);
                                gotOcsp = true;
                                // Embed delegated responder cert in /DSS /Certs and fetch its revocation unless ocsp-nocheck is set
                                if (verified.responderCert) {
                                    if (!certMap.has(verified.responderCert.fingerprint256)) {
                                        certMap.set(verified.responderCert.fingerprint256, verified.responderCert);
                                    }
                                    if (
                                        !verified.responderCert.hasOcspNoCheck &&
                                        !processedCerts.has(verified.responderCert.fingerprint256)
                                    ) {
                                        queue.push(verified.responderCert);
                                    }
                                }
                                break;
                            }
                        }
                    } catch {
                        // Fall through to next OCSP URL or CRL
                    }
                }
            }

            // 2. Fallback with CRL from CDP URLs if no definitive OCSP obtained
            if (!gotOcsp && cert.crlUrls.length > 0) {
                for (const url of cert.crlUrls.slice(0, MAX_URLS_PER_CERT)) {
                    if (fetchedCrlUrls.has(url) || budget.remaining <= 0) continue;
                    budget.remaining--;
                    try {
                        const rawCrl = await this.fetchBytesSafely(
                            url,
                            { method: 'GET' },
                            this.maxCrlResponseBytes,
                        );
                        if (rawCrl) {
                            const crlBuf = pemToDer(rawCrl);
                            // Validate CRL structure and signature so HTML error pages are never embedded
                            const isValidCrl = issuer
                                ? Boolean(verifyCrlForCertificate(crlBuf, cert, issuer)?.signatureValid)
                                : isValidDerSequence(crlBuf);
                            if (crlBuf.length > 0 && isValidCrl) {
                                fetchedCrlUrls.add(url);
                                crls.push(crlBuf);
                                break;
                            }
                        }
                    } catch {
                        // Try next CRL URL
                    }
                }
            }
        }

        return {
            certs: [...certMap.values()].map((c) => c.rawDer),
            ocsps,
            crls,
        };
    }

    private async fetchMissingCaIssuers(
        certMap: Map<string, ParsedCertificate>,
        budget: { remaining: number },
        maxDepth = 5,
    ): Promise<void> {
        const fetchedUrls = new Set<string>();
        for (let depth = 0; depth < maxDepth; depth++) {
            const current = [...certMap.values()];
            let addedAny = false;

            for (const cert of current) {
                if (cert.subjectDer.equals(cert.issuerDer)) continue;
                const hasIssuer = current.some(
                    (c) =>
                        c.fingerprint256 !== cert.fingerprint256 &&
                        cert.x509.checkIssued(c.x509) &&
                        cert.x509.verify(c.x509.publicKey),
                );
                if (hasIssuer) continue;

                for (const url of cert.caIssuersUrls.slice(0, MAX_URLS_PER_CERT)) {
                    if (fetchedUrls.has(url) || budget.remaining <= 0) continue;
                    fetchedUrls.add(url);
                    budget.remaining--;
                    try {
                        const buf = await this.fetchBytesSafely(
                            url,
                            { method: 'GET' },
                            this.maxOcspResponseBytes,
                        );
                        if (!buf) continue;
                        const issuerCert = parseCertificate(pemToDer(buf));
                        if (!certMap.has(issuerCert.fingerprint256)) {
                            certMap.set(issuerCert.fingerprint256, issuerCert);
                            addedAny = true;
                        }
                    } catch {
                        // Ignore unreachable or non-X.509 AIA caIssuers endpoints
                    }
                }
            }

            if (!addedAny) break;
        }
    }

    private async fetchBytesSafely(
        url: string,
        init: { method: 'GET' | 'POST'; headers?: Record<string, string>; body?: Uint8Array },
        maxBytes: number,
    ): Promise<Buffer | undefined> {
        const res = await fetchBytesWithPolicy(url, {
            ...init,
            timeoutMs: this.timeoutMs,
            maxResponseBytes: maxBytes,
            fetchFn: this.fetchFn,
            lookupFn: this.lookupFn,
            enforceSsrfGuard: true,
            allowPrivateNetworks: this.allowPrivateNetworks,
        });
        return res.ok ? res.body : undefined;
    }
}
