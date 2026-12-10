import { createHash } from 'node:crypto';
import {
    TAG,
    decodeDer,
    decodeIntegerBigInt,
    encodeAlgorithmIdentifier,
    encodeOctetString,
    encodeSequence,
} from '../asn1/der.js';
import { OID } from '../asn1/oids.js';
import { parseCertificate, pemToDer, type ParsedCertificate } from '../asn1/x509.js';
import type { RevocationProvider, ValidationDataBundle } from '../pades/types.js';
import { verifyOcspForCertificate } from './verify.js';

/**
 * Builds an RFC 6960 OCSPRequest DER for a subject certificate and its issuer certificate.
 */
export function buildOcspRequest(
    subjectCert: ParsedCertificate,
    issuerCert: ParsedCertificate,
): Buffer {
    // RFC 6960 §4.1.1: CertID uses SHA-1 by broadest responder compatibility
    const hashAlg = encodeAlgorithmIdentifier(OID.SHA1);
    const issuerNameHash = createHash('sha1').update(issuerCert.subjectDer).digest();
    const issuerKeyHash = createHash('sha1').update(issuerCert.subjectPublicKeyBytes).digest();

    const certId = encodeSequence([
        hashAlg,
        encodeOctetString(issuerNameHash),
        encodeOctetString(issuerKeyHash),
        subjectCert.serialNumberDer,
    ]);

    const singleRequest = encodeSequence([certId]);
    const requestList = encodeSequence([singleRequest]);
    const tbsRequest = encodeSequence([requestList]);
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

export interface HttpRevocationProviderOptions {
    /** HTTP request timeout in ms (default: 10000) */
    timeoutMs?: number;
    /** Optional custom fetch implementation */
    fetchFn?: typeof fetch;
}

/**
 * Built-in HTTP RevocationProvider that queries OCSP (via AIA) and downloads CRLs (via CDP)
 * for all certificates in a chain to build a PAdES B-LT /DSS ValidationDataBundle.
 */
export class HttpRevocationProvider implements RevocationProvider {
    private readonly timeoutMs: number;
    private readonly fetchFn: typeof fetch;

    constructor(options?: HttpRevocationProviderOptions) {
        this.timeoutMs = options?.timeoutMs ?? 10000;
        this.fetchFn = options?.fetchFn ?? fetch;
    }

    async collectValidationData(certificatesDer: Buffer[]): Promise<ValidationDataBundle> {
        const certMap = new Map<string, ParsedCertificate>();
        for (const der of certificatesDer) {
            const parsed = parseCertificate(der);
            certMap.set(parsed.fingerprint256, parsed);
        }

        // 0. Follow AIA caIssuers URLs (RFC 5280 §4.2.2.1) to complete missing intermediate certs
        await this.fetchMissingCaIssuers(certMap);

        const parsedCerts = [...certMap.values()];
        const ocsps: Buffer[] = [];
        const crls: Buffer[] = [];
        const fetchedCrlUrls = new Set<string>();

        for (const cert of parsedCerts) {
            // Skip self-signed root certificates
            if (cert.subjectDer.equals(cert.issuerDer)) {
                continue;
            }

            // Find issuer in the chain
            const issuer = parsedCerts.find(
                (candidate) =>
                    candidate.fingerprint256 !== cert.fingerprint256 &&
                    candidate.subjectDer.equals(cert.issuerDer),
            );

            // 1. Try OCSP if issuer is known and AIA has OCSP URLs
            let gotOcsp = false;
            if (issuer && cert.ocspUrls.length > 0) {
                const ocspReq = buildOcspRequest(cert, issuer);
                for (const url of cert.ocspUrls) {
                    try {
                        const resp = await this.fetchWithTimeout(url, {
                            method: 'POST',
                            headers: {
                                'Content-Type': 'application/ocsp-request',
                                Accept: 'application/ocsp-response',
                            },
                            body: new Uint8Array(ocspReq),
                        });
                        if (resp.ok) {
                            const respDer = Buffer.from(await resp.arrayBuffer());
                            if (isOcspResponseSuccessful(respDer)) {
                                const verified = verifyOcspForCertificate(respDer, cert, issuer);
                                if (verified?.signatureValid) {
                                    ocsps.push(respDer);
                                    gotOcsp = true;
                                    break;
                                }
                            }
                        }
                    } catch {
                        // Fall through to next OCSP URL or CRL
                    }
                }
            }

            // 2. Fallback with CRL from CDP URLs if no verified OCSP obtained
            if (!gotOcsp && cert.crlUrls.length > 0) {
                for (const url of cert.crlUrls) {
                    if (fetchedCrlUrls.has(url)) continue;
                    try {
                        const resp = await this.fetchWithTimeout(url, { method: 'GET' });
                        if (resp.ok) {
                            const rawCrl = Buffer.from(await resp.arrayBuffer());
                            const crlBuf = pemToDer(rawCrl);
                            if (crlBuf.length > 0) {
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
                        c.subjectDer.equals(cert.issuerDer),
                );
                if (hasIssuer) continue;

                for (const url of cert.caIssuersUrls) {
                    if (fetchedUrls.has(url)) continue;
                    if (!url.startsWith('http://') && !url.startsWith('https://')) continue;
                    fetchedUrls.add(url);
                    try {
                        const resp = await this.fetchWithTimeout(url, { method: 'GET' });
                        if (!resp.ok) continue;
                        const buf = Buffer.from(await resp.arrayBuffer());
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

    private async fetchWithTimeout(url: string, init: RequestInit): Promise<Response> {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), this.timeoutMs);
        try {
            return await this.fetchFn(url, { ...init, signal: controller.signal });
        } finally {
            clearTimeout(timer);
        }
    }
}
