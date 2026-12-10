import { randomBytes } from 'node:crypto';
import {
    TAG,
    decodeDer,
    decodeIntegerBigInt,
    encodeAlgorithmIdentifier,
    encodeBoolean,
    encodeInteger,
    encodeOctetString,
    encodeOid,
    encodeSequence,
} from '../asn1/der.js';
import { hashNameToOid, type HashAlgorithmName } from '../asn1/oids.js';
import { verifyTimestampToken } from '../cms/parser.js';
import type { HttpTsaOptions, TsaClient } from '../pades/types.js';

/**
 * Builds an RFC 3161 TimeStampReq DER structure.
 */
export function buildTimeStampReq(
    digest: Buffer,
    hashAlgorithm: HashAlgorithmName,
    options?: { policyOid?: string; nonce?: Buffer; certReq?: boolean },
): Buffer {
    const algId = encodeAlgorithmIdentifier(hashNameToOid(hashAlgorithm));
    const messageImprint = encodeSequence([algId, encodeOctetString(digest)]);
    const items: Buffer[] = [encodeInteger(1), messageImprint];

    if (options?.policyOid) {
        items.push(encodeOid(options.policyOid));
    }
    const nonce = options?.nonce ?? randomBytes(8);
    items.push(encodeInteger(nonce));
    if (options?.certReq !== false) {
        items.push(encodeBoolean(true));
    }
    return encodeSequence(items);
}

/**
 * Parses an RFC 3161 TimeStampResp DER structure and returns the embedded TimeStampToken DER.
 */
export function parseTimeStampResp(respDer: Buffer): Buffer {
    const resp = decodeDer(respDer);
    if (resp.tag !== TAG.SEQUENCE || resp.children.length < 1) {
        throw new Error('Invalid RFC 3161 TimeStampResp');
    }
    const pkiStatusInfo = resp.children[0]!;
    if (pkiStatusInfo.tag !== TAG.SEQUENCE || pkiStatusInfo.children.length < 1) {
        throw new Error('Invalid PKIStatusInfo in TimeStampResp');
    }
    const status = Number(decodeIntegerBigInt(pkiStatusInfo.children[0]!));
    // 0 = granted, 1 = grantedWithMods
    if (status !== 0 && status !== 1) {
        throw new Error(`TSA rejected timestamp request with PKIStatus=${status}`);
    }
    const token = resp.children[1];
    if (!token) {
        throw new Error('TSA response granted status but omitted TimeStampToken');
    }
    return token.bytes;
}

/**
 * Built-in HTTP RFC 3161 Time-Stamping Authority client using Node.js global fetch.
 */
export class HttpTsaClient implements TsaClient {
    private readonly options: HttpTsaOptions;

    constructor(options: HttpTsaOptions) {
        this.options = options;
    }

    async getTimestampToken(digest: Buffer, hashAlgorithm: HashAlgorithmName): Promise<Buffer> {
        // Generate positive 64-bit nonce (clear MSB so ASN.1 INTEGER is always positive)
        const nonceBytes = randomBytes(8);
        nonceBytes[0] = nonceBytes[0]! & 0x7f;
        const expectedNonce = BigInt('0x' + nonceBytes.toString('hex'));

        const reqDer = buildTimeStampReq(digest, hashAlgorithm, {
            policyOid: this.options.policyOid,
            nonce: nonceBytes,
            certReq: true,
        });

        const headers: Record<string, string> = {
            'Content-Type': 'application/timestamp-query',
            Accept: 'application/timestamp-reply',
            ...this.options.headers,
        };

        if (this.options.username !== undefined) {
            const creds = Buffer.from(
                `${this.options.username}:${this.options.password ?? ''}`,
                'utf8',
            ).toString('base64');
            headers['Authorization'] = `Basic ${creds}`;
        }

        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), this.options.timeoutMs ?? 15000);
        try {
            const response = await fetch(this.options.url, {
                method: 'POST',
                headers,
                body: new Uint8Array(reqDer),
                signal: controller.signal,
            });

            if (!response.ok) {
                throw new Error(`TSA HTTP error ${response.status} ${response.statusText}`);
            }

            const respBuf = Buffer.from(await response.arrayBuffer());
            const tokenDer = parseTimeStampResp(respBuf);

            // RFC 3161 §2.4.2: verify returned messageImprint, nonce, and TSA signature
            const check = verifyTimestampToken(tokenDer, digest, {
                expectedNonce,
                isPreHashed: true,
            });
            if (!check.valid) {
                throw new Error(`Invalid RFC 3161 TimeStampToken from TSA: ${check.error}`);
            }

            return tokenDer;
        } finally {
            clearTimeout(timeout);
        }
    }
}

export function resolveTsaClient(tsa?: TsaClient | HttpTsaOptions): TsaClient | undefined {
    if (!tsa) return undefined;
    if ('getTimestampToken' in tsa) {
        return tsa;
    }
    return new HttpTsaClient(tsa);
}
