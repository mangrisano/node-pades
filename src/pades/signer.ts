import {
    constants as cryptoConstants,
    createPrivateKey,
    createPublicKey,
    sign as cryptoSign,
    type KeyObject,
} from 'node:crypto';
import { decodeDer, decodeIntegerBigInt, TAG } from '../asn1/der.js';
import { hashByteLength } from '../asn1/oids.js';
import { parseCertificate } from '../asn1/x509.js';
import { PadesError } from '../errors.js';
import type { SignatureAlgorithm, Signer, SignInput } from './types.js';

function extractPssSaltLengthFromParams(paramsDer?: Buffer): number | undefined {
    if (!paramsDer) return undefined;
    try {
        const seq = decodeDer(paramsDer);
        if (seq.tag !== TAG.SEQUENCE) return undefined;
        for (const child of seq.children) {
            // RSASSA-PSS-params [2] EXPLICIT saltLength INTEGER
            if (child.tagClass === 2 && child.tagNumber === 2 && child.children[0]) {
                const n = Number(decodeIntegerBigInt(child.children[0]!));
                if (Number.isSafeInteger(n) && n >= 0) return n;
            }
        }
        // RFC 4055 §3.1: omitted [2] saltLength defaults to 20
        return 20;
    } catch {
        return undefined;
    }
}

export interface PemSignerOptions {
    /** Signer X.509 certificate (PEM string or DER Buffer) */
    certificate: Buffer | string;
    /** Private key (PEM string, DER PKCS#8/SEC1/PKCS#1 Buffer, or Node.js KeyObject) */
    privateKey: Buffer | string | KeyObject;
    /** Optional passphrase if `privateKey` is encrypted */
    passphrase?: string | Buffer;
    /** Optional intermediate / root CA certificates to embed in CMS and /DSS */
    certificateChain?: Array<Buffer | string>;
    /** Optional explicit signature algorithm (inferred from certificate public key if omitted) */
    signatureAlgorithm?: SignatureAlgorithm;
    /** Optional RSA-PSS salt length in bytes (defaults to hash output length) */
    pssSaltLength?: number;
}

/**
 * Creates a ready-to-use `Signer` backed by a local PEM/DER private key and X.509 certificate.
 * Supports RSA PKCS#1 v1.5, RSA-PSS, ECDSA (P-256/384/521/Brainpool), Ed25519, and Ed448
 * with fail-fast key-to-certificate public key verification.
 */
export function createPemSigner(options: PemSignerOptions): Signer {
    const parsedCert = parseCertificate(options.certificate);
    let keyObj: KeyObject;
    try {
        keyObj =
            options.privateKey instanceof Object && 'type' in options.privateKey
                ? options.privateKey
                : createPrivateKey({
                      key: options.privateKey,
                      ...(options.passphrase !== undefined ? { passphrase: options.passphrase } : {}),
                  });
    } catch (err) {
        throw new PadesError(
            `Failed to load privateKey: ${err instanceof Error ? err.message : String(err)}`,
            { code: 'CONFIGURATION_ERROR', cause: err },
        );
    }

    if (keyObj.type !== 'private') {
        throw new PadesError(`Expected a private key, got "${keyObj.type}"`, {
            code: 'CONFIGURATION_ERROR',
        });
    }
    if (keyObj.asymmetricKeyType === 'rsa-pss' && options.signatureAlgorithm === 'rsa-pkcs1v15') {
        throw new PadesError(
            'RSA-PSS restricted privateKey cannot be used with signatureAlgorithm="rsa-pkcs1v15"',
            { code: 'CONFIGURATION_ERROR' },
        );
    }

    // Fail-fast: ensure the private key's derived public key matches the signer certificate SPKI
    const derivedPubSpki = createPublicKey(keyObj).export({ type: 'spki', format: 'der' });
    const certPubSpki = parsedCert.x509.publicKey.export({ type: 'spki', format: 'der' });
    if (!derivedPubSpki.equals(certPubSpki)) {
        throw new PadesError('Provided privateKey does not match the signer certificate public key', {
            code: 'CONFIGURATION_ERROR',
        });
    }

    const chainDer = (options.certificateChain ?? []).map((c) => parseCertificate(c).rawDer);

    return {
        signatureAlgorithm: options.signatureAlgorithm,
        pssSaltLength: options.pssSaltLength,

        getCertificate(): Buffer {
            return parsedCert.rawDer;
        },

        getCertificateChain(): Buffer[] {
            return chainDer;
        },

        async sign(input: SignInput): Promise<Buffer> {
            const { signedAttrsDer, hashAlgorithm, signatureAlgorithm, signatureAlgorithmParamsDer } = input;
            if (signatureAlgorithm === 'ed25519' || signatureAlgorithm === 'ed448') {
                return cryptoSign(null, signedAttrsDer, keyObj);
            }
            if (signatureAlgorithm === 'rsa-pss') {
                const saltLength =
                    extractPssSaltLengthFromParams(signatureAlgorithmParamsDer) ??
                    options.pssSaltLength ??
                    hashByteLength(hashAlgorithm);
                return cryptoSign(hashAlgorithm, signedAttrsDer, {
                    key: keyObj,
                    padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
                    saltLength,
                });
            }
            return cryptoSign(hashAlgorithm, signedAttrsDer, keyObj);
        },
    };
}
