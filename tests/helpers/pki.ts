import { execFileSync } from 'node:child_process';
import { constants as cryptoConstants, createHash, createSign, randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
    encodeAlgorithmIdentifier,
    encodeBoolean,
    encodeContext,
    encodeGeneralizedTime,
    encodeInteger,
    encodeOctetString,
    encodeOid,
    encodeSequence,
    encodeSet,
    encodeTlv,
    TAG,
} from '../../src/asn1/der.js';
import { OID, hashByteLength, hashNameToOid, type HashAlgorithmName } from '../../src/asn1/oids.js';
import { buildEssCertIdV2, parseCertificate } from '../../src/asn1/x509.js';
import type { RevocationProvider, SignatureAlgorithm, Signer, TsaClient } from '../../src/index.js';

export interface TestPki {
    dir: string;
    rootCertPem: string;
    rootCertDer: Buffer;
    rsaSignerCertPem: string;
    rsaSignerKeyPem: string;
    ecSignerCertPem: string;
    ecSignerKeyPem: string;
    tsaCertPem: string;
    tsaKeyPem: string;
    crlDer: Buffer;
    revokedRsaCrlDer: Buffer;
    untrustedCaCertPem: string;
    rootKeyPem: string;
    cleanup: () => void;
}

/**
 * Generates a real X.509 test PKI using OpenSSL:
 * - Root CA
 * - RSA-2048 Signer cert (signed by Root CA)
 * - ECDSA P-256 Signer cert (signed by Root CA)
 * - TSA cert with extendedKeyUsage=timeStamping (signed by Root CA)
 * - Real DER CRL issued by Root CA
 * - Separate Untrusted Root CA for negative trust tests
 */
export function createTestPki(): TestPki {
    const dir = mkdtempSync(join(tmpdir(), 'node-pades-pki-'));
    const p = (name: string) => join(dir, name);

    const run = (args: string[]) => {
        execFileSync('openssl', args, { cwd: dir, stdio: 'pipe' });
    };

    writeFileSync(p('index.txt'), '');
    writeFileSync(p('serial'), '1000\n');
    writeFileSync(p('crlnumber'), '01\n');
    writeFileSync(
        p('ca.cnf'),
        `[ca]
default_ca = CA_default

[CA_default]
dir = ${dir}
database = $dir/index.txt
new_certs_dir = $dir
certificate = $dir/root.crt
private_key = $dir/root.key
serial = $dir/serial
crlnumber = $dir/crlnumber
default_md = sha256
default_days = 365
default_crl_days = 30
policy = policy_any

[policy_any]
commonName = supplied

[v3_ca]
subjectKeyIdentifier = hash
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign

[v3_signer]
subjectKeyIdentifier = hash
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, nonRepudiation

[v3_tsa]
subjectKeyIdentifier = hash
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, timeStamping
`,
    );

    // 1. Root CA
    run(['genrsa', '-out', p('root.key'), '2048']);
    run([
        'req',
        '-x509',
        '-new',
        '-key',
        p('root.key'),
        '-sha256',
        '-days',
        '3650',
        '-subj',
        '/CN=NodePades Test Root CA',
        '-config',
        p('ca.cnf'),
        '-extensions',
        'v3_ca',
        '-out',
        p('root.crt'),
    ]);

    // 2. RSA Signer
    run(['genrsa', '-out', p('rsa.key'), '2048']);
    run(['req', '-new', '-key', p('rsa.key'), '-subj', '/CN=Mario Rossi RSA', '-out', p('rsa.csr')]);
    run([
        'x509',
        '-req',
        '-in',
        p('rsa.csr'),
        '-CA',
        p('root.crt'),
        '-CAkey',
        p('root.key'),
        '-CAcreateserial',
        '-days',
        '365',
        '-sha256',
        '-extfile',
        p('ca.cnf'),
        '-extensions',
        'v3_signer',
        '-out',
        p('rsa.crt'),
    ]);

    // 3. ECDSA P-256 Signer
    run(['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', p('ec.key')]);
    run(['req', '-new', '-key', p('ec.key'), '-subj', '/CN=Giulia Bianchi ECDSA', '-out', p('ec.csr')]);
    run([
        'x509',
        '-req',
        '-in',
        p('ec.csr'),
        '-CA',
        p('root.crt'),
        '-CAkey',
        p('root.key'),
        '-CAcreateserial',
        '-days',
        '365',
        '-sha256',
        '-extfile',
        p('ca.cnf'),
        '-extensions',
        'v3_signer',
        '-out',
        p('ec.crt'),
    ]);

    // 4. TSA cert
    run(['genrsa', '-out', p('tsa.key'), '2048']);
    run(['req', '-new', '-key', p('tsa.key'), '-subj', '/CN=NodePades Test TSA', '-out', p('tsa.csr')]);
    run([
        'x509',
        '-req',
        '-in',
        p('tsa.csr'),
        '-CA',
        p('root.crt'),
        '-CAkey',
        p('root.key'),
        '-CAcreateserial',
        '-days',
        '365',
        '-sha256',
        '-extfile',
        p('ca.cnf'),
        '-extensions',
        'v3_tsa',
        '-out',
        p('tsa.crt'),
    ]);

    // 5. Real CRL (clean) + CRL with RSA signer revoked
    run(['ca', '-config', p('ca.cnf'), '-gencrl', '-out', p('root.crl.pem')]);
    run(['crl', '-in', p('root.crl.pem'), '-outform', 'DER', '-out', p('root.crl.der')]);

    run(['ca', '-config', p('ca.cnf'), '-revoke', p('rsa.crt')]);
    run(['ca', '-config', p('ca.cnf'), '-gencrl', '-out', p('revoked.crl.pem')]);
    run(['crl', '-in', p('revoked.crl.pem'), '-outform', 'DER', '-out', p('revoked.crl.der')]);

    // 6. Untrusted CA
    run(['genrsa', '-out', p('untrusted.key'), '2048']);
    run([
        'req',
        '-x509',
        '-new',
        '-key',
        p('untrusted.key'),
        '-sha256',
        '-days',
        '365',
        '-subj',
        '/CN=Untrusted CA',
        '-out',
        p('untrusted.crt'),
    ]);

    const rootCertPem = readFileSync(p('root.crt'), 'utf8');
    const rootCertDer = parseCertificate(rootCertPem).rawDer;

    return {
        dir,
        rootCertPem,
        rootCertDer,
        rsaSignerCertPem: readFileSync(p('rsa.crt'), 'utf8'),
        rsaSignerKeyPem: readFileSync(p('rsa.key'), 'utf8'),
        ecSignerCertPem: readFileSync(p('ec.crt'), 'utf8'),
        ecSignerKeyPem: readFileSync(p('ec.key'), 'utf8'),
        tsaCertPem: readFileSync(p('tsa.crt'), 'utf8'),
        tsaKeyPem: readFileSync(p('tsa.key'), 'utf8'),
        crlDer: readFileSync(p('root.crl.der')),
        revokedRsaCrlDer: readFileSync(p('revoked.crl.der')),
        untrustedCaCertPem: readFileSync(p('untrusted.crt'), 'utf8'),
        rootKeyPem: readFileSync(p('root.key'), 'utf8'),
        cleanup: () => rmSync(dir, { recursive: true, force: true }),
    };
}

export function createShortLivedTsa(pki: TestPki) {
    const run = (...args: string[]) => execFileSync('openssl', args, { cwd: pki.dir, stdio: 'pipe' });
    run('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'short.key',
        '-subj', '/CN=Short TSA', '-out', 'short.csr');
    run('x509', '-req', '-in', 'short.csr', '-CA', 'root.crt', '-CAkey', 'root.key',
        '-set_serial', '0x4001', '-days', '1', '-extfile', 'ca.cnf', '-extensions', 'v3_tsa', '-out', 'short.crt');
    return {
        ...pki,
        tsaCertPem: readFileSync(join(pki.dir, 'short.crt'), 'utf8'),
        tsaKeyPem: readFileSync(join(pki.dir, 'short.key'), 'utf8'),
    };
}

function createIntermediateCa(pki: TestPki, name: 'issuer' | 'tsa-issuer') {
    const run = (...args: string[]) => execFileSync('openssl', args, { cwd: pki.dir, stdio: 'pipe' });
    run('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${name}.key`,
        '-subj', `/CN=${name === 'issuer' ? 'Test Issuing CA' : 'Test TSA CA'}`, '-out', `${name}.csr`);
    run('x509', '-req', '-in', `${name}.csr`, '-CA', 'root.crt', '-CAkey', 'root.key',
        '-set_serial', name === 'issuer' ? '0x2001' : '0x3001', '-extfile', 'ca.cnf', '-extensions', 'v3_ca',
        '-out', `${name}.crt`);
    return { run, issuer: readFileSync(join(pki.dir, `${name}.crt`), 'utf8') };
}

export function createIntermediateTsa(pki: TestPki) {
    const { run, issuer } = createIntermediateCa(pki, 'tsa-issuer');
    run('x509', '-req', '-in', 'tsa.csr', '-CA', 'tsa-issuer.crt', '-CAkey', 'tsa-issuer.key',
        '-set_serial', '0x3002', '-extfile', 'ca.cnf', '-extensions', 'v3_tsa', '-out', 'chained-tsa.crt');
    return {
        issuer,
        issuerKey: readFileSync(join(pki.dir, 'tsa-issuer.key'), 'utf8'),
        certificate: readFileSync(join(pki.dir, 'chained-tsa.crt'), 'utf8'),
    };
}

/** Keep the TSA directly under the root while adding a separate issuing CA for the signer. */
export function createIntermediateSigner(pki: TestPki) {
    const { run, issuer } = createIntermediateCa(pki, 'issuer');
    run('x509', '-req', '-in', 'rsa.csr', '-CA', 'issuer.crt', '-CAkey', 'issuer.key',
        '-set_serial', '0x2002', '-extfile', 'ca.cnf', '-extensions', 'v3_signer', '-out', 'leaf.crt');
    const certificate = readFileSync(join(pki.dir, 'leaf.crt'), 'utf8');
    const time = new Date(Math.ceil(Date.now() / 1000) * 1000 + 5000);
    const utc = (date: Date) => date.toISOString().slice(2, 19).replace(/\D/g, '') + 'Z';
    const config = readFileSync(join(pki.dir, 'ca.cnf'), 'utf8').replace('$dir/index.txt', '$dir/chain-index.txt');
    writeFileSync(join(pki.dir, 'chain.cnf'), config);
    writeFileSync(join(pki.dir, 'chain-index.txt'), '');
    run('ca', '-batch', '-notext', '-config', 'chain.cnf', '-cert', 'issuer.crt', '-keyfile', 'issuer.key',
        '-extensions', 'v3_signer', '-startdate', utc(new Date(time.getTime() + 1000)),
        '-in', 'rsa.csr', '-out', 'future.crt');
    const futureCertificate = readFileSync(join(pki.dir, 'future.crt'), 'utf8');
    const ca = parseCertificate(issuer);
    function crl(authority: 'issuer' | 'root', entry = '') {
        writeFileSync(join(pki.dir, 'chain-index.txt'), entry);
        const pem = run('ca', '-config', 'chain.cnf', '-cert', `${authority}.crt`, '-keyfile', `${authority}.key`,
            '-gencrl', '-crl_lastupdate', utc(new Date(time.getTime() + (authority === 'issuer' ? 1000 : 3000))));
        return execFileSync('openssl', ['crl', '-outform', 'DER'], { input: pem });
    }
    const leafCrl = crl('issuer');
    return {
        certificate, futureCertificate, issuer, time, leafCrl, fingerprint256: ca.fingerprint256,
        issuerCrl(revokedAt?: Date, reason: 'cessationOfOperation' | 'CACompromise' = 'cessationOfOperation') {
            return crl('root', revokedAt
                ? `R\t${utc(ca.validTo)}\t${utc(revokedAt)},${reason}\t2001\tunknown\t/CN=Test Issuing CA\n` : '');
        },
    };
}

/**
 * Creates a custom async Signer backed by a PEM private key (simulates HSM/KMS/remote signer).
 */
export function createAsyncTestSigner(options: {
    certPem: string;
    keyPem: string;
    chainPems?: string[];
    signatureAlgorithm?: SignatureAlgorithm;
}): Signer {
    return {
        signatureAlgorithm: options.signatureAlgorithm,
        async getCertificate() {
            return options.certPem;
        },
        async getCertificateChain() {
            return options.chainPems ?? [];
        },
        async sign({ signedAttrsDer, hashAlgorithm, signatureAlgorithm }) {
            const signer = createSign(hashAlgorithm);
            signer.update(signedAttrsDer);
            signer.end();
            if (signatureAlgorithm === 'rsa-pss') {
                return signer.sign({
                    key: options.keyPem,
                    padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
                    saltLength: hashByteLength(hashAlgorithm),
                });
            }
            return signer.sign(options.keyPem);
        },
    };
}

/**
 * Creates an in-memory RFC 3161 TSA client that produces real, cryptographically valid
 * DER-encoded TimeStampTokens signed by the test TSA certificate.
 */
export function createMockTsaClient(pki: TestPki, options?: {
    intermediate?: string;
    genTime?: Date;
    stepSeconds?: number;
    accuracySeconds?: number;
    fraction?: string;
    ordering?: boolean;
}): TsaClient {
    const tsaCert = parseCertificate(pki.tsaCertPem);
    const rootCert = parseCertificate(pki.rootCertPem);
    const chain = options?.intermediate ? [parseCertificate(options.intermediate).rawDer] : [];
    let count = 0;

    return {
        async getTimestampToken(digest: Buffer, hashAlgorithm: HashAlgorithmName): Promise<Buffer> {
            const hashAlgId = encodeAlgorithmIdentifier(hashNameToOid(hashAlgorithm));
            const messageImprint = encodeSequence([hashAlgId, encodeOctetString(digest)]);
            const serial = randomBytes(8);
            const genTime = new Date((options?.genTime?.getTime() ?? Date.now()) + count++ * (options?.stepSeconds ?? 0) * 1000);

            const tstInfoDer = encodeSequence([
                encodeInteger(1),
                encodeOid('1.2.3.4.1'),
                messageImprint,
                encodeInteger(serial),
                options?.fraction
                    ? encodeTlv(TAG.GENERALIZED_TIME, Buffer.from(
                        encodeGeneralizedTime(genTime).subarray(2, -1).toString('ascii') + `.${options.fraction}Z`,
                    ))
                    : encodeGeneralizedTime(genTime),
                ...(options?.accuracySeconds !== undefined ? [encodeSequence([encodeInteger(options.accuracySeconds)])] : []),
                ...(options?.ordering ? [encodeBoolean(true)] : []),
            ]);

            const tstDigest = createHash(hashAlgorithm).update(tstInfoDer).digest();
            const essCertIdV2 = buildEssCertIdV2(tsaCert, hashAlgorithm);

            const attrs = [
                encodeSequence([encodeOid(OID.CONTENT_TYPE), encodeSet([encodeOid(OID.TST_INFO)])]),
                encodeSequence([encodeOid(OID.MESSAGE_DIGEST), encodeSet([encodeOctetString(tstDigest)])]),
                encodeSequence([
                    encodeOid(OID.SIGNING_CERTIFICATE_V2),
                    encodeSet([encodeSequence([encodeSequence([essCertIdV2])])]),
                ]),
            ];
            const signedAttrsSet = encodeSet(attrs, true);
            const sortedContent = Buffer.concat([...attrs].sort((a, b) => Buffer.compare(a, b)));

            const signer = createSign(hashAlgorithm);
            signer.update(signedAttrsSet);
            signer.end();
            const sigBytes = signer.sign(pki.tsaKeyPem);

            const sigAlgOid =
                hashAlgorithm === 'sha256'
                    ? OID.SHA256_WITH_RSA
                    : hashAlgorithm === 'sha384'
                      ? OID.SHA384_WITH_RSA
                      : OID.SHA512_WITH_RSA;

            const signerInfo = encodeSequence([
                encodeInteger(1),
                encodeSequence([tsaCert.issuerDer, tsaCert.serialNumberDer]),
                hashAlgId,
                encodeContext(0, sortedContent, true),
                encodeAlgorithmIdentifier(sigAlgOid),
                encodeOctetString(sigBytes),
            ]);

            const encapContentInfo = encodeSequence([
                encodeOid(OID.TST_INFO),
                encodeContext(0, encodeOctetString(tstInfoDer), true),
            ]);

            const signedData = encodeSequence([
                encodeInteger(3),
                encodeSet([hashAlgId]),
                encapContentInfo,
                encodeContext(0, Buffer.concat([tsaCert.rawDer, ...chain, rootCert.rawDer]), true),
                encodeSet([signerInfo]),
            ]);

            return encodeSequence([
                encodeOid(OID.SIGNED_DATA),
                encodeContext(0, signedData, true),
            ]);
        },
    };
}

/**
 * Builds a real, cryptographically signed RFC 6960 OCSPResponse (BasicOCSPResponse)
 * signed directly by the issuing CA.
 */
export function createSignedOcspResponse(
    pki: Pick<TestPki, 'rootCertPem' | 'rootKeyPem'>,
    subjectCertPem: string,
    status: 'good' | 'revoked' | 'unknown',
    now = new Date(),
    nextUpdate?: Date,
): Buffer {
    const subjectCert = parseCertificate(subjectCertPem);
    const issuerCert = parseCertificate(pki.rootCertPem);

    const hashAlg = encodeAlgorithmIdentifier(OID.SHA1);
    const issuerNameHash = createHash('sha1').update(issuerCert.subjectDer).digest();
    const issuerKeyHash = createHash('sha1').update(issuerCert.subjectPublicKeyBytes).digest();

    const certId = encodeSequence([
        hashAlg,
        encodeOctetString(issuerNameHash),
        encodeOctetString(issuerKeyHash),
        subjectCert.serialNumberDer,
    ]);

    const certStatus = status === 'revoked'
        ? encodeContext(1, encodeGeneralizedTime(now), true)
        : Buffer.from([status === 'good' ? 0x80 : 0x82, 0x00]);

    const singleResponse = encodeSequence([
        certId, certStatus, encodeGeneralizedTime(now),
        ...(nextUpdate ? [encodeContext(0, encodeGeneralizedTime(nextUpdate), true)] : []),
    ]);
    const responderIdByName = encodeContext(1, issuerCert.subjectDer, true);
    const tbsResponseData = encodeSequence([
        responderIdByName,
        encodeGeneralizedTime(now),
        encodeSequence([singleResponse]),
    ]);

    const signer = createSign('sha256');
    signer.update(tbsResponseData);
    signer.end();
    const sigBytes = signer.sign(pki.rootKeyPem);

    const basicOcspResp = encodeSequence([
        tbsResponseData,
        encodeAlgorithmIdentifier(OID.SHA256_WITH_RSA),
        Buffer.concat([
            Buffer.from([0x03]),
            encodeDerLen(sigBytes.length + 1),
            Buffer.from([0x00]),
            sigBytes,
        ]),
    ]);

    const responseBytes = encodeSequence([
        encodeOid(OID.OCSP_BASIC),
        encodeOctetString(basicOcspResp),
    ]);

    // OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED (0=successful), responseBytes [0] EXPLICIT ResponseBytes }
    return encodeSequence([
        Buffer.from([0x0a, 0x01, 0x00]),
        encodeContext(0, responseBytes, true),
    ]);
}

function encodeDerLen(len: number): Buffer {
    if (len < 0x80) return Buffer.from([len]);
    const bytes: number[] = [];
    let n = len;
    while (n > 0) {
        bytes.unshift(n & 0xff);
        n = Math.floor(n / 256);
    }
    return Buffer.from([0x80 | bytes.length, ...bytes]);
}

/**
 * Creates a mock RevocationProvider returning the test CA certificate and real DER CRL.
 */
export function createMockRevocationProvider(pki: TestPki): RevocationProvider {
    return {
        async collectValidationData(certificatesDer: Buffer[]) {
            return {
                certs: [...certificatesDer, pki.rootCertDer],
                ocsps: [],
                crls: [pki.crlDer],
            };
        },
    };
}

/**
 * Builds a minimal, valid classic PDF 1.4 document with an uncompressed xref table.
 */
export function createClassicPdf(header = '%PDF-1.4\n'): Buffer {
    const objects = [
        '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
        '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
        '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n',
        '4 0 obj\n<< /Length 44 >>\nstream\nBT /F1 18 Tf 72 720 Td (Hello PAdES!) Tj ET\nendstream\nendobj\n',
        '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
    ];

    return assembleClassicPdf(header, objects);
}

export function assembleClassicPdf(header: string, objects: string[], trailerEntries = ''): Buffer {
    const offsets: number[] = [];
    let body = header;
    for (const obj of objects) {
        offsets.push(Buffer.byteLength(body, 'latin1'));
        body += obj;
    }

    const xrefOffset = Buffer.byteLength(body, 'latin1');
    let xref = `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
    for (const off of offsets) {
        xref += `${String(off).padStart(10, '0')} 00000 n \n`;
    }
    const trailer = `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R ${trailerEntries}>>\nstartxref\n${xrefOffset}\n%%EOF\n`;
    return Buffer.from(body + xref + trailer, 'latin1');
}
