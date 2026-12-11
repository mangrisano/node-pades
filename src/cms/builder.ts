import { createHash } from 'node:crypto';
import {
    TAG,
    encodeAlgorithmIdentifier,
    encodeContext,
    encodeInteger,
    encodeOctetString,
    encodeOid,
    encodeSequence,
    encodeSet,
} from '../asn1/der.js';
import { OID, hashByteLength, hashNameToOid, type HashAlgorithmName } from '../asn1/oids.js';
import { buildEssCertIdV2, parseCertificate, type ParsedCertificate } from '../asn1/x509.js';
import { PadesError } from '../errors.js';
import type { SignatureAlgorithm, Signer } from '../pades/types.js';
import { parseCmsSignedData, verifyCmsCrypto } from './parser.js';

export interface BuildPadesCmsOptions {
    /** Digest of the PDF ByteRange bytes */
    documentDigest: Buffer;
    /** Hash algorithm used to compute documentDigest */
    hashAlgorithm: HashAlgorithmName;
    /** Custom asynchronous signer */
    signer: Signer;
    /**
     * SignerIdentifier format in CMS SignerInfo (RFC 5652 §5.3).
     * Defaults to 'issuerAndSerialNumber' (version 1).
     * 'subjectKeyIdentifier' uses SignerInfo version 3 (requires SKI extension on certificate).
     */
    signerIdentifier?: 'issuerAndSerialNumber' | 'subjectKeyIdentifier';
    /** Optional callback to obtain an RFC 3161 timestamp token over the signature value (PAdES B-T) */
    getSignatureTimestamp?: (signatureValue: Buffer) => Promise<Buffer>;
}

export interface BuildPadesCmsResult {
    /** DER-encoded CMS ContentInfo(SignedData) */
    cmsDer: Buffer;
    /** Raw signature value bytes (used for VRI key calculation and timestamping) */
    signatureValue: Buffer;
    /** Parsed signer certificate */
    signerCert: ParsedCertificate;
    /** All embedded certificates (signer + chain), DER encoded */
    embeddedCertsDer: Buffer[];
}

function inferSignatureAlgorithm(cert: ParsedCertificate): SignatureAlgorithm {
    const keyType = cert.x509.publicKey.asymmetricKeyType;
    if (keyType === 'ec') return 'ecdsa';
    if (keyType === 'rsa-pss') return 'rsa-pss';
    if (keyType === 'rsa') return 'rsa-pkcs1v15';
    throw new Error(`Unsupported signer certificate public key type: ${String(keyType)}`);
}

function encodeSignatureAlgorithmIdentifier(
    sigAlg: SignatureAlgorithm,
    hashAlg: HashAlgorithmName,
): Buffer {
    if (sigAlg === 'rsa-pkcs1v15') {
        const oid =
            hashAlg === 'sha256'
                ? OID.SHA256_WITH_RSA
                : hashAlg === 'sha384'
                    ? OID.SHA384_WITH_RSA
                    : OID.SHA512_WITH_RSA;
        return encodeAlgorithmIdentifier(oid);
    }

    if (sigAlg === 'ecdsa') {
        const oid =
            hashAlg === 'sha256'
                ? OID.ECDSA_WITH_SHA256
                : hashAlg === 'sha384'
                    ? OID.ECDSA_WITH_SHA384
                    : OID.ECDSA_WITH_SHA512;
        // RFC 5754 / RFC 3279: ECDSA AlgorithmIdentifier parameters MUST be omitted
        return encodeAlgorithmIdentifier(oid, null);
    }

    // RSA-PSS (RFC 4055 / RFC 8017)
    const hashOid = hashNameToOid(hashAlg);
    const hashAlgId = encodeAlgorithmIdentifier(hashOid);
    const mgf1AlgId = encodeAlgorithmIdentifier(OID.MGF1, hashAlgId);
    const saltLen = hashByteLength(hashAlg);
    const pssParams = encodeSequence([
        encodeContext(0, hashAlgId, true),
        encodeContext(1, mgf1AlgId, true),
        encodeContext(2, encodeInteger(saltLen), true),
    ]);
    return encodeAlgorithmIdentifier(OID.RSASSA_PSS, pssParams);
}

function encodeAttribute(oid: string, values: Buffer[]): Buffer {
    return encodeSequence([encodeOid(oid), encodeSet(values)]);
}

/**
 * Normalizes IEEE P1363 raw ECDSA signatures (r || s of 64/96/132 bytes, as returned by WebCrypto / Azure Key Vault)
 * into ASN.1 DER SEQUENCE { r INTEGER, s INTEGER } required by CMS (RFC 5753).
 */
function normalizeEcdsaSignatureToDer(sig: Buffer): Buffer {
    if (sig.length > 0 && sig[0] === TAG.SEQUENCE) {
        return sig;
    }
    if (sig.length === 64 || sig.length === 96 || sig.length === 132) {
        const half = sig.length / 2;
        const r = sig.subarray(0, half);
        const s = sig.subarray(half);
        return encodeSequence([encodeInteger(r), encodeInteger(s)]);
    }
    return sig;
}

/**
 * Builds a PAdES-compliant detached CMS SignedData (ETSI EN 319 142-1 / CAdES-B / CAdES-T).
 * Per ETSI EN 319 142-1 §6.3, the CMS signing-time attribute is intentionally omitted.
 */
export async function buildPadesCms(options: BuildPadesCmsOptions): Promise<BuildPadesCmsResult> {
    const { documentDigest, hashAlgorithm, signer, getSignatureTimestamp } = options;

    const rawSignerCert = await signer.getCertificate();
    const signerCert = parseCertificate(rawSignerCert);

    const chainInputs = signer.getCertificateChain ? await signer.getCertificateChain() : [];
    const chainCerts = chainInputs.map((c) => parseCertificate(c));

    // Deduplicate certificates by SHA-256 fingerprint
    const seen = new Set<string>([signerCert.fingerprint256]);
    const embeddedCertsDer: Buffer[] = [signerCert.rawDer];
    for (const c of chainCerts) {
        if (!seen.has(c.fingerprint256)) {
            seen.add(c.fingerprint256);
            embeddedCertsDer.push(c.rawDer);
        }
    }

    const signatureAlgorithm = signer.signatureAlgorithm ?? inferSignatureAlgorithm(signerCert);
    const digestAlgId = encodeAlgorithmIdentifier(hashNameToOid(hashAlgorithm));

    // 1. Build SignedAttributes (ETSI EN 319 142-1 §6.3: contentType, messageDigest, signing-certificate-v2)
    const attrContentType = encodeAttribute(OID.CONTENT_TYPE, [encodeOid(OID.DATA)]);
    const attrMessageDigest = encodeAttribute(OID.MESSAGE_DIGEST, [encodeOctetString(documentDigest)]);
    const essCertIdV2 = buildEssCertIdV2(signerCert, hashAlgorithm);
    const signingCertificateV2 = encodeSequence([encodeSequence([essCertIdV2])]);
    const attrSigningCertV2 = encodeAttribute(OID.SIGNING_CERTIFICATE_V2, [signingCertificateV2]);

    const signedAttrsList = [attrContentType, attrMessageDigest, attrSigningCertV2];
    // RFC 5652 §5.4: DER encoding of SignedAttributes as SET OF (tag 0x31) for hashing/signing
    const signedAttrsSetDer = encodeSet(signedAttrsList, true);
    // Extract sorted content bytes of the SET to re-tag as [0] IMPLICIT (0xA0) inside SignerInfo
    // We sort the exact same way encodeSet does:
    const sortedAttrsContent = Buffer.concat(
        [...signedAttrsList].sort((a, b) => Buffer.compare(a, b)),
    );
    const signedAttrsImplicit0 = encodeContext(0, sortedAttrsContent, true);

    // 2. Call the custom async signer
    const signedAttrsDigest = createHash(hashAlgorithm).update(signedAttrsSetDer).digest();
    const rawSignatureValue = await signer.sign({
        signedAttrsDer: signedAttrsSetDer,
        digest: signedAttrsDigest,
        hashAlgorithm,
        signatureAlgorithm,
    });

    if (!Buffer.isBuffer(rawSignatureValue) || rawSignatureValue.length === 0) {
        throw new PadesError('Signer returned an empty or invalid signature buffer', {
            code: 'SIGNER_ERROR',
        });
    }

    const signatureValue =
        signatureAlgorithm === 'ecdsa'
            ? normalizeEcdsaSignatureToDer(rawSignatureValue)
            : rawSignatureValue;

    // 3. Optional PAdES B-T unsigned attribute: id-aa-signatureTimeStampToken
    let unsignedAttrsImplicit1: Buffer | undefined;
    if (getSignatureTimestamp) {
        const tstTokenDer = await getSignatureTimestamp(signatureValue);
        const attrTimestamp = encodeAttribute(OID.SIGNATURE_TIMESTAMP_TOKEN, [tstTokenDer]);
        unsignedAttrsImplicit1 = encodeContext(1, attrTimestamp, true);
    }

    // 4. Assemble SignerInfo (RFC 5652 §5.3)
    const useSki = options.signerIdentifier === 'subjectKeyIdentifier';
    let signerInfoVersion = 1;
    let sidEncoded: Buffer;
    if (useSki) {
        if (!signerCert.subjectKeyIdentifier) {
            throw new Error(
                'signerIdentifier="subjectKeyIdentifier" requires the signer certificate to contain a SubjectKeyIdentifier (2.5.29.14) extension',
            );
        }
        signerInfoVersion = 3;
        // SubjectKeyIdentifier ::= [0] IMPLICIT OCTET STRING
        sidEncoded = encodeContext(0, signerCert.subjectKeyIdentifier, false);
    } else {
        sidEncoded = encodeSequence([signerCert.issuerDer, signerCert.serialNumberDer]);
    }

    const sigAlgId = encodeSignatureAlgorithmIdentifier(signatureAlgorithm, hashAlgorithm);

    const signerInfoFields: Buffer[] = [
        encodeInteger(signerInfoVersion),
        sidEncoded,
        digestAlgId,
        signedAttrsImplicit0,
        sigAlgId,
        encodeOctetString(signatureValue),
    ];
    if (unsignedAttrsImplicit1) {
        signerInfoFields.push(unsignedAttrsImplicit1);
    }
    const signerInfo = encodeSequence(signerInfoFields);

    // 5. Assemble SignedData (RFC 5652 §5.1) — detached (no eContent in encapContentInfo)
    // RFC 5652 §5.1: SignedData version MUST be 3 if any SignerInfo is version 3
    const signedDataVersion = signerInfoVersion === 3 ? 3 : 1;
    const encapContentInfo = encodeSequence([encodeOid(OID.DATA)]);
    // X.690 §11.6: CertificateSet is [0] IMPLICIT SET OF CertificateChoices — sort DER lexicographically
    const sortedCertsDer = [...embeddedCertsDer].sort((a, b) => Buffer.compare(a, b));
    const certificatesImplicit0 = encodeContext(0, Buffer.concat(sortedCertsDer), true);

    const signedData = encodeSequence([
        encodeInteger(signedDataVersion),
        encodeSet([digestAlgId]), // digestAlgorithms
        encapContentInfo,
        certificatesImplicit0,
        encodeSet([signerInfo]), // signerInfos
    ]);

    // 6. Wrap in ContentInfo and self-verify produced signature against signer certificate
    const cmsDer = encodeSequence([
        encodeOid(OID.SIGNED_DATA),
        encodeContext(0, signedData, true),
    ]);

    if (!verifyCmsCrypto(parseCmsSignedData(cmsDer))) {
        throw new PadesError(
            'Signer produced a signature that failed cryptographic verification against its certificate ' +
                '(check signing key, hash algorithm, or RSA-PSS/ECDSA encoding)',
            { code: 'SIGNER_ERROR' },
        );
    }

    return {
        cmsDer,
        signatureValue,
        signerCert,
        embeddedCertsDer,
    };
}
