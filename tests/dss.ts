import { execFile, execFileSync } from 'node:child_process';
import { createHash, createPrivateKey } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { delimiter, join } from 'node:path';
import { promisify } from 'node:util';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PDFDocument } from 'pdf-lib';
import { addDocTimestamp, addLtv, createPemSigner, extendLta, formatValidationReportXml, parseCertificate, parseCmsSignedData, signPdf, verifyPdf } from '../src/index.js';
import { extractExistingSignatures, parsePdfDocument } from '../src/pdf/parser.js';
import { extractSignedBytes } from '../src/pdf/incremental.js';
import {
    createClassicPdf, createMockRevocationProvider, createMockTsaClient, createSignedOcspResponse,
    createIntermediateSigner, createIntermediateTsa, createShortLivedTsa, createTestPki, type TestPki,
} from './helpers/pki.js';

const classpath = ['tests/dss/target/classes', 'tests/dss/target/dependency/*'].join(delimiter);
const crl = 'revocation CRL true';
const levels = ['B-B', 'B-T', 'B-LT', 'B-LTA'] as const;

function approval(level: typeof levels[number], field = 'Signature1') {
    return `signature ${field} PAdES_BASELINE_${level.slice(2)} TOTAL_PASSED null true true`;
}

function alterContent(pdf: Buffer) {
    const index = pdf.indexOf('Hello PAdES!');
    expect(index).toBeGreaterThan(0);
    pdf.write('J', index);
}

async function dss(...args: string[]) {
    const { stdout } = await promisify(execFile)('java', [
        '-Djava.awt.headless=true', '-XX:TieredStopAtLevel=1', '-XX:ActiveProcessorCount=2',
        '-cp', classpath, 'DssInterop', ...args,
    ], {
        encoding: 'utf8', timeout: 60000,
    });
    return stdout;
}

describe('EU DSS offline validation', () => {
    let pki: TestPki;
    let date: Date;
    beforeAll(() => {
        pki = createTestPki();
        date = new Date(Math.floor(Date.now() / 1000) * 1000 + 1000);
    });
    afterAll(() => pki?.cleanup());

    async function validate(pdf: Buffer, externalCrl: boolean, trusted = true,
        inspect?: { chain: 'chain' | 'tsa' | 'history' | 'next-update'; validationDate: Date }) {
        const file = join(pki.dir, 'sample.pdf');
        writeFileSync(file, pdf);
        const root = trusted ? 'root.crt' : 'untrusted.crt';
        const validationDate = inspect?.validationDate ?? new Date(date.getTime() + 2000);
        const output = await dss(file, join(pki.dir, root), String(validationDate.getTime()),
            ...(externalCrl ? [join(pki.dir, 'root.crl.der')] : inspect ? [`--${inspect.chain}`] : []),
        );
        const report = verifyPdf(pdf, {
            validationDate,
            trustedCertificates: [trusted ? pki.rootCertPem : pki.untrustedCaCertPem],
            requireRevocationData: !externalCrl,
        });
        return { report, lines: output.trim().split(/\r?\n/).sort() };
    }

    function signatureTime(coveredTimestamps = 0) {
        return `timestamp SIGNATURE_TIMESTAMP true true true 1 ${coveredTimestamps} 0 ${date.getTime()}`;
    }

    function archive(previous = 1) {
        return `timestamp DOCUMENT_TIMESTAMP true true true 1 ${previous} 1 ${date.getTime() + (previous - 1) * 1000}`;
    }

    function options(ec = false) {
        return {
            signer: createPemSigner({
                certificate: ec ? pki.ecSignerCertPem : pki.rsaSignerCertPem,
                privateKey: ec ? pki.ecSignerKeyPem : pki.rsaSignerKeyPem,
                certificateChain: [pki.rootCertPem],
            }),
            signingDate: date,
            tsa: createMockTsaClient(pki, { genTime: date }),
            revocationProvider: createMockRevocationProvider(pki),
        };
    }

    it.each(levels.flatMap(level => [
        { level, algorithm: 'RSA' }, { level, algorithm: 'ECDSA' },
    ]))('recognizes $algorithm $level', async ({ algorithm, level }) => {
        const ec = algorithm === 'ECDSA';
        let input = createClassicPdf();
        if (ec) {
            const doc = await PDFDocument.create();
            doc.addPage();
            input = Buffer.from(await doc.save({ useObjectStreams: true }));
        }
        const pdf = await signPdf(input, { ...options(ec), level });
        const { report, lines } = await validate(pdf, level === 'B-B' || level === 'B-T');
        expect(report.overallLevel).toBe(level);
        expect(report.status).toBe('TOTAL_PASSED');
        const expected = [approval(level), crl];
        if (level !== 'B-B') expected.push(signatureTime());
        if (level === 'B-LTA') expected.push(archive());
        expect(lines).toEqual(expected.sort());
        if (level !== 'B-B') {
            const sig = extractExistingSignatures(parsePdfDocument(pdf))[0]!;
            const { signatureTimestampTokenDer, signatureValue } = parseCmsSignedData(sig.contentsDer).signerInfo;
            if (!signatureTimestampTokenDer) throw new Error('Missing RFC 3161 signature timestamp');
            const token = join(pki.dir, 'token.der');
            writeFileSync(token, signatureTimestampTokenDer);
            const data = join(pki.dir, 'signature.bin');
            writeFileSync(data, signatureValue);
            execFileSync('openssl', ['ts', '-verify', '-token_in', '-in', token, '-data', data,
                '-CAfile', join(pki.dir, 'root.crt')], { stdio: 'pipe', timeout: 10000 });
        }
    });

    describe('intermediate CA', () => {
        let chain: ReturnType<typeof createIntermediateSigner>;
        beforeAll(() => { chain = createIntermediateSigner(pki); });
        const revoked = 'REVOKED_CA_NO_POE';
        const untrusted = 'NO_CERTIFICATE_CHAIN_FOUND';
        it.each([
            { name: 'good' },
            { name: 'after', offset: 1 },
            { name: 'pre-issuance', offset: 2, expected: 'NOT_YET_VALID', dssReason: 'NOT_YET_VALID' },
            { name: 'equal', offset: 0, expected: revoked, dssReason: revoked },
            { name: 'before', offset: -1, expected: revoked, dssReason: revoked },
            { name: 'overlap', offset: 1, accuracySeconds: 2, expected: revoked },
            { name: 'compromise', offset: 1, expected: revoked },
            { name: 'missing', expected: 'TRY_LATER', dssReason: 'CERTIFICATE_CHAIN_GENERAL_FAILURE' },
            { name: 'untrusted', expected: untrusted, dssReason: untrusted },
            { name: 'ocsp-after', offset: 1, ocsp: true },
            { name: 'ocsp-equal', offset: 0, ocsp: true, expected: revoked, dssReason: revoked },
        ])('compares $name', async ({ name, offset, accuracySeconds, ocsp, expected, dssReason }) => {
            const revokedAt = offset === undefined ? undefined : new Date(chain.time.getTime() + offset * 1000);
            const missing = name === 'missing';
            const trusted = name !== 'untrusted';
            const tsaSource = missing || ocsp ? 'OCSP' : 'CRL';
            const pdf = await signPdf(createClassicPdf(), {
                level: 'B-LT', signingDate: chain.time,
                strictLtv: !missing,
                signer: createPemSigner({
                    certificate: name === 'pre-issuance' ? chain.futureCertificate : chain.certificate,
                    privateKey: pki.rsaSignerKeyPem,
                    certificateChain: [chain.issuer, pki.rootCertPem],
                }),
                tsa: createMockTsaClient(pki, { genTime: chain.time, accuracySeconds }),
                revocationProvider: {
                    async collectValidationData(certs) {
                        if (missing || ocsp) {
                            const ocsps = [createSignedOcspResponse(pki, pki.tsaCertPem, 'good', chain.time)];
                            if (revokedAt) ocsps.push(createSignedOcspResponse(pki, chain.issuer, 'revoked', revokedAt));
                            return { certs, crls: [chain.leafCrl], ocsps };
                        }
                        const reason = name === 'compromise' ? 'CACompromise' : 'cessationOfOperation';
                        return { certs, crls: [chain.leafCrl, chain.issuerCrl(revokedAt, reason)], ocsps: [] };
                    },
                },
            });
            const validationDate = new Date(chain.time.getTime() + 60000);
            const { report, lines } = await validate(pdf, false, trusted, { chain: 'chain', validationDate });
            const id = createHash('sha256').update(pdf).digest('hex');
            const outcome = (reason?: string) => reason === 'NOT_YET_VALID' ? 'TOTAL_FAILED'
                : reason ? 'INDETERMINATE' : 'TOTAL_PASSED';
            const verdict = `${outcome(dssReason)} ${dssReason ?? 'null'}`;
            const caStatus = revokedAt ? `REVOKED ${revokedAt.getTime()}` : 'GOOD -';
            expect(lines, id).toEqual([
                `signature Signature1 PAdES_BASELINE_${missing ? 'T' : 'LT'} ${verdict} true ${trusted}`,
                `timestamp SIGNATURE_TIMESTAMP true true ${trusted} 1 0 0 ${chain.time.getTime()}`,
                'evidence Mario Rossi RSA CRL GOOD -',
                `evidence NodePades Test TSA ${tsaSource} GOOD -`,
                ...(missing ? [] : [`evidence Test Issuing CA ${ocsp ? 'OCSP' : 'CRL'} ${caStatus}`]),
                crl, `revocation ${tsaSource} true`, ...(ocsp ? ['revocation OCSP true'] : []),
            ].sort());
            const status = outcome(expected);
            expect(report, id).toMatchObject({
                status, signatures: [{ status, chainTrusted: trusted, integrityValid: true, revocationStatus: 'good' }],
            });
            expect(report.signatures[0]!.subIndication).toBe(expected);
            if (revokedAt) {
                const xml = formatValidationReportXml(report);
                if (expected) expect(xml).toContain(`<vr:SubIndication>urn:etsi:019102:subindication:${expected}</vr:SubIndication>`);
                expect(xml).toContain(`<vr:ValidationObjectId VOReference="certificate-${chain.fingerprint256.toLowerCase()}"/>`);
                expect(xml).toContain(`<vr:RevocationTime>${revokedAt.toISOString()}</vr:RevocationTime>`);
            }
        });
    });

    it('checks OCSP nextUpdate with a still-valid TSA on the same B-LTA revision', async () => {
        const nextUpdate = new Date(date.getTime() + 60000);
        const ocsps = [
            createSignedOcspResponse(pki, pki.rsaSignerCertPem, 'good', date, new Date(date.getTime() + 120000)),
            createSignedOcspResponse(pki, pki.tsaCertPem, 'good', date, nextUpdate),
        ];
        const pdf = await signPdf(createClassicPdf(), {
            ...options(), level: 'B-LTA', tsa: createMockTsaClient(pki, { genTime: date, stepSeconds: 10 }),
            revocationProvider: {
                async collectValidationData(certs) {
                    return { certs, crls: [], ocsps };
                },
            },
        });
        for (const delta of [-1, 0, 1]) {
            const validationDate = new Date(nextUpdate.getTime() + delta);
            const { lines, report } = await validate(pdf, false, true, { chain: 'next-update', validationDate });
            const fresh = delta < 0;
            const verdict = fresh ? 'PASSED null' : 'INDETERMINATE TRY_LATER';
            const docTime = new Date(date.getTime() + 10000);
            expect(lines, `DSS: nextUpdate offset ${delta} ms`).toEqual([
                'policy - FAIL', approval('B-LTA'),
                `best Signature1 ${(fresh ? date : validationDate).getTime()}`,
                'evidence Mario Rossi RSA OCSP GOOD -', 'evidence NodePades Test TSA OCSP GOOD -',
                'revocation OCSP true', 'revocation OCSP true',
                `freshness NodePades Test TSA ${date.getTime()} ${nextUpdate.getTime()} ${verdict}`,
                signatureTime(),
                `timestamp DOCUMENT_TIMESTAMP true true true 1 1 2 ${docTime.getTime()}`,
                `validation SIGNATURE_TIMESTAMP ${date.getTime()} ${verdict}`,
                `validation DOCUMENT_TIMESTAMP ${docTime.getTime()} ${verdict}`,
                `archive ${date.getTime()} ${verdict} -`,
                `archive ${docTime.getTime()} ${verdict} -`,
            ].sort());
            const status = fresh ? 'TOTAL_PASSED' : 'INDETERMINATE';
            expect.soft(report, `node-pades: nextUpdate offset ${delta} ms`).toMatchObject({
                status,
                signatures: [date, docTime].map(time => ({
                    status, bestSignatureTime: fresh ? time : undefined,
                    subIndication: fresh ? undefined : 'REVOCATION_OUT_OF_BOUNDS_NO_POE',
                    timestamp: { valid: true, genTime: time },
                })),
            });
            expect(verifyPdf(pdf, { validationDate, trustedCertificates: [pki.rootCertPem] }).status).toBe('TOTAL_PASSED');
        }
    });

    describe('TSA chain', () => {
        let chain: ReturnType<typeof createIntermediateTsa>;
        let time: Date;
        beforeAll(() => {
            chain = createIntermediateTsa(pki);
            time = new Date(Math.ceil(Date.now() / 1000) * 1000 + 5000);
        });

        it.each([
            { role: 'none', state: 'good' },
            { role: 'signer', state: 'missing' },
            ...(['tsa', 'issuer'] as const).flatMap(role =>
                (['missing', 'unknown', 'stale', 'revoked'] as const).map(state => ({ role, state }))),
        ] as const)('checks $role $state', async ({ role, state }) => {
            const tsa = createMockTsaClient({ ...pki, tsaCertPem: chain.certificate }, {
                genTime: time, stepSeconds: 10, intermediate: chain.issuer,
            });
            const issuer = { rootCertPem: chain.issuer, rootKeyPem: chain.issuerKey };
            const certificates = [
                ['signer', 'Mario Rossi RSA', pki.rsaSignerCertPem, pki],
                ['issuer', 'Test TSA CA', chain.issuer, pki],
                ['tsa', 'NodePades Test TSA', chain.certificate, issuer],
            ] as const;
            const evidence: string[] = [];
            const responses = certificates.flatMap(([target, name, certificate, ca]) => {
                const value = role === target ? state : 'good';
                if (value === 'missing') return [];
                const detail = value === 'revoked' ? `REVOKED ${time.getTime()}` : value === 'unknown' ? 'UNKNOWN -' : 'GOOD -';
                evidence.push(`evidence ${name} OCSP ${detail}`, 'revocation OCSP true');
                return [createSignedOcspResponse(ca, certificate, value === 'stale' ? 'good' : value,
                    time, value === 'stale' ? new Date(time.getTime() + 20000) : undefined)];
            });
            const signed = await signPdf(createClassicPdf(), {
                ...options(), signingDate: time, level: 'B-LT', tsa,
                strictLtv: state !== 'missing' && state !== 'unknown',
                revocationProvider: {
                    async collectValidationData(certs) {
                        return { certs, crls: [], ocsps: responses };
                    },
                },
            });
            const stamped = await addDocTimestamp(signed, { tsa });
            const validationDate = new Date(time.getTime() + 60000);
            const signerMissing = role === 'signer';
            const tsaCovered = signerMissing || state === 'good';
            const timestampReason = state === 'revoked' ? (role === 'issuer' ? 'REVOKED_CA_NO_POE' : 'REVOKED_NO_POE')
                : 'CERTIFICATE_CHAIN_GENERAL_FAILURE';
            const timestampVerdict = tsaCovered || state === 'stale' ? 'PASSED null' : `INDETERMINATE ${timestampReason}`;
            const reason = state === 'revoked' ? 'REVOKED_CA_NO_POE'
                : state === 'stale' ? 'REVOCATION_OUT_OF_BOUNDS_NO_POE' : 'TRY_LATER';
            for (const pdf of [signed, stamped]) {
                const { lines, report } = await validate(pdf, false, true, { chain: 'tsa', validationDate });
                const archive = pdf === stamped;
                const level = state === 'missing' ? 'T' : archive ? 'LTA' : 'LT';
                const signature = signerMissing ? 'INDETERMINATE CERTIFICATE_CHAIN_GENERAL_FAILURE' : 'TOTAL_PASSED null';
                const best = state === 'good' || state === 'stale' ? time : validationDate;
                expect(lines, createHash('sha256').update(pdf).digest('hex')).toEqual([
                    ...evidence,
                    `signature Signature1 PAdES_BASELINE_${level} ${signature} true true`,
                    `best Signature1 ${best.getTime()}`,
                    `timestamp SIGNATURE_TIMESTAMP true true true 1 0 0 ${time.getTime()}`,
                    `validation SIGNATURE_TIMESTAMP ${time.getTime()} ${timestampVerdict}`,
                    ...(archive ? [
                        `timestamp DOCUMENT_TIMESTAMP true true true 1 1 ${responses.length} ${time.getTime() + 10000}`,
                        `validation DOCUMENT_TIMESTAMP ${time.getTime() + 10000} ${timestampVerdict}`,
                    ] : []),
                ].sort());
                const status = state === 'good' ? 'TOTAL_PASSED' : 'INDETERMINATE';
                expect(report.status).toBe(status);
                expect(report.signatures).toHaveLength(archive ? 2 : 1);
                expect(report.signatures[0]).toMatchObject({
                    status, subIndication: state === 'good' ? undefined : reason,
                    bestSignatureTime: tsaCovered ? time : undefined,
                });
                if (archive) {
                    expect(report.signatures[1]).toMatchObject({
                        isDocTimestamp: true, status: tsaCovered ? 'TOTAL_PASSED' : 'INDETERMINATE',
                        subIndication: tsaCovered ? undefined : reason,
                        bestSignatureTime: tsaCovered ? new Date(time.getTime() + 10000) : undefined,
                        timestamp: { genTime: new Date(time.getTime() + 10000) },
                    });
                }
            }
        });
    });

    it('checks archival renewal', async () => {
        const pdf = await signPdf(createClassicPdf(), { ...options(), level: 'B-LTA' });
        const renewed = await extendLta(pdf, {
            ...options(), tsa: createMockTsaClient(pki, { genTime: new Date(date.getTime() + 1000) }),
        });
        const { report, lines } = await validate(renewed, false);
        expect(lines).toEqual([approval('B-LTA'), crl, signatureTime(), archive(), archive(2)].sort());
        expect(report).toMatchObject({ overallLevel: 'B-LTA', status: 'TOTAL_PASSED' });
    });

    describe('archive continuity', () => {
        let first: TestPki;
        beforeAll(() => { first = createShortLivedTsa(pki); });

        const renewal = 48 * 3600;
        const validation = renewal + 5;
        it.each<{ inclusion: 'early' | 'late' | 'absent' | 'unsealed' | 'late-renewal'; issued: number; expires?: number }>([
            { inclusion: 'early', issued: 0 },
            { inclusion: 'late', issued: 0 },
            { inclusion: 'unsealed', issued: 0 },
            { inclusion: 'absent', issued: 0 },
            { inclusion: 'late', issued: 15, expires: 60 },
            { inclusion: 'late', issued: 25, expires: 60 },
            { inclusion: 'late-renewal', issued: 0 },
            ...[-1, 0, 1].map(delta => ({ inclusion: 'late' as const, issued: 0, expires: validation + delta })),
        ])('historical TSA OCSP: %o', async scenario => {
            const { inclusion, issued } = scenario;
            const start = Math.ceil(Date.now() / 1000) * 1000 + 5000;
            const at = (seconds: number) => new Date(start + seconds * 1000);
            const nextUpdate = 72 * 3600;
            const oldNextUpdate = scenario.expires ?? nextUpdate;
            const original = createMockTsaClient(first, { genTime: at(0), stepSeconds: 10, accuracySeconds: 1 });
            const signer = createSignedOcspResponse(pki, pki.rsaSignerCertPem, 'good', at(0), at(nextUpdate));
            const current = createSignedOcspResponse(pki, pki.tsaCertPem, 'good', at(0), at(nextUpdate));
            const old = createSignedOcspResponse(pki, first.tsaCertPem, 'good', at(issued), at(oldNextUpdate));
            // Construct incomplete revisions without relaxing verification.
            const evidence = (...ocsps: Buffer[]) => ({
                strictLtv: false,
                revocationProvider: {
                    async collectValidationData(certs: Buffer[]) {
                        return { certs, crls: [], ocsps: [signer, ...ocsps] };
                    },
                },
            });
            const lt = await signPdf(createClassicPdf(), {
                ...options(), signingDate: at(0), level: 'B-LT', tsa: original, ...evidence(),
            });
            let pdf = await addDocTimestamp(lt, { tsa: original });
            const lateRenewal = inclusion === 'late-renewal';
            if (!lateRenewal) {
                pdf = await extendLta(pdf, {
                    tsa: createMockTsaClient(pki, { genTime: at(20), accuracySeconds: 1 }),
                    ...(inclusion === 'early' ? evidence(current, old) : evidence(current)),
                });
            }
            const absent = inclusion === 'absent';
            const sealed = !absent && inclusion !== 'unsealed';
            pdf = await extendLta(pdf, {
                tsa: createMockTsaClient(pki, { genTime: at(renewal), accuracySeconds: 1 }),
                ...(sealed ? evidence(current, old) : evidence(current)),
            });
            if (inclusion === 'unsealed') pdf = await addLtv(pdf, evidence(current, old));
            const validationDate = at(validation);
            const { report, lines } = await validate(pdf, false, true, { chain: 'history', validationDate });
            const strict = await validate(pdf, false, true, { chain: 'next-update', validationDate });
            const renewals = lateRenewal ? [renewal] : [20, renewal];
            const common = [
                approval(absent ? 'B-T' : 'B-LTA'),
                'evidence Mario Rossi RSA OCSP GOOD -', 'evidence NodePades Test TSA OCSP GOOD -',
                'revocation OCSP true', 'revocation OCSP true',
                `freshness NodePades Test TSA ${start} ${at(nextUpdate).getTime()} PASSED null`,
                `timestamp SIGNATURE_TIMESTAMP true true true 1 0 0 ${start}`,
                `timestamp DOCUMENT_TIMESTAMP true true true 1 1 1 ${at(10).getTime()}`,
                ...renewals.flatMap((offset, i) => {
                    const coversOld = offset === renewal ? sealed : inclusion === 'early';
                    const time = at(offset).getTime();
                    return [
                        `timestamp DOCUMENT_TIMESTAMP true true true 1 ${i + 2} ${coversOld ? 3 : 2} ${time}`,
                        `validation DOCUMENT_TIMESTAMP ${time} PASSED null`,
                        `archive ${time} PASSED null -`,
                    ];
                }),
            ];
            const digest = createHash('sha256').update(pdf).digest('hex');
            for (const [policy, actual] of [['default', lines], ['nextUpdate', strict.lines]] as const) {
                const stale = policy === 'nextUpdate' && oldNextUpdate <= validation;
                const freshness = stale ? 'INDETERMINATE TRY_LATER' : 'PASSED null';
                const basic = absent ? 'INDETERMINATE CERTIFICATE_CHAIN_GENERAL_FAILURE'
                    : stale ? freshness : 'INDETERMINATE OUT_OF_BOUNDS_NOT_REVOKED';
                const archive = absent || lateRenewal || stale ? basic : 'PASSED null';
                const control = absent || stale ? '-' : validationDate.getTime();
                const best = lateRenewal ? renewal : absent || stale ? 20 : 0;
                expect(actual, `${policy} ${digest}`).toEqual([
                    ...common,
                    policy === 'default' ? 'policy IGNORE -' : 'policy - FAIL',
                    `best Signature1 ${at(best).getTime()}`,
                    ...(absent ? [] : [
                        'evidence Short TSA OCSP GOOD -', 'revocation OCSP true',
                        `freshness Short TSA ${at(issued).getTime()} ${at(oldNextUpdate).getTime()} ${freshness}`,
                    ]),
                    `validation SIGNATURE_TIMESTAMP ${start} ${basic}`,
                    `validation DOCUMENT_TIMESTAMP ${at(10).getTime()} ${basic}`,
                    `archive ${start} ${archive} ${control}`,
                    `archive ${at(10).getTime()} ${archive} ${control}`,
                ].sort());
            }
            const recovered = !absent && !lateRenewal && oldNextUpdate > validation;
            const status = recovered ? 'TOTAL_PASSED' : 'INDETERMINATE';
            expect(report).toMatchObject({
                status, validationTime: validationDate,
                signatures: [
                    { status, bestSignatureTime: at(recovered ? 0 : lateRenewal ? renewal : 20) },
                    {
                        status, subIndication: recovered ? undefined : 'OUT_OF_BOUNDS_NO_POE',
                        bestSignatureTime: recovered ? at(10) : undefined,
                        signerCertificate: { expiredAtValidationTime: true },
                    },
                    ...renewals.map(offset => ({ isDocTimestamp: true, status: 'TOTAL_PASSED', bestSignatureTime: at(offset) })),
                ],
            });
        });

        it.each(['complete', 'missing', 'expired', 'modified'])('checks two renewals: %s', async scenario => {
            const start = Math.ceil(Date.now() / 1000) * 1000 + 5000;
            const at = (seconds: number) => new Date(start + seconds * 1000);
            const original = createMockTsaClient(first, { genTime: at(0), stepSeconds: 10, accuracySeconds: 1 });
            const evidence = [pki.rsaSignerCertPem, first.tsaCertPem, pki.tsaCertPem].map(cert =>
                createSignedOcspResponse(pki, cert, 'good', at(0), at(259200)));
            const provider = (includeNew: boolean) => ({
                async collectValidationData(certs: Buffer[]) {
                    return { certs, crls: [], ocsps: evidence.slice(0, includeNew ? 3 : 2) };
                },
            });
            const lt = await signPdf(createClassicPdf(), {
                ...options(), signingDate: at(0), level: 'B-LT', tsa: original, revocationProvider: provider(false),
            });
            const modified = scenario === 'modified';
            if (modified) alterContent(lt);
            let pdf = await addDocTimestamp(lt, { tsa: original });
            const times = [10, 20, scenario === 'expired' ? 172800 : 30];
            const stamps: string[] = [];
            for (const [index, seconds] of times.entries()) {
                const gap = index === 1 && scenario === 'missing';
                const expired = index === 2 && scenario === 'expired';
                const hasNewEvidence = index > 0 && !gap;
                const previous = pdf;
                if (index > 0) {
                    pdf = await extendLta(previous, {
                        tsa: createMockTsaClient(pki, { genTime: at(seconds), accuracySeconds: 1 }),
                        revocationProvider: provider(hasNewEvidence),
                    });
                    expect(pdf.subarray(0, previous.length).equals(previous)).toBe(true);
                }
                const stamp = extractExistingSignatures(parsePdfDocument(pdf)).at(-1)!;
                expect(stamp.subFilter).toBe('ETSI.RFC3161');
                expect(stamp.byteRange[0]).toBe(0);
                expect(stamp.byteRange[1]).toBeGreaterThanOrEqual(index ? previous.length : lt.length);
                expect(stamp.byteRange[2] + stamp.byteRange[3]).toBe(pdf.length);
                const token = join(pki.dir, 'archive.der');
                const data = join(pki.dir, 'archive.bin');
                writeFileSync(token, stamp.contentsDer);
                writeFileSync(data, extractSignedBytes(pdf, stamp.byteRange));
                execFileSync('openssl', [
                    'ts', '-verify', '-token_in', '-in', token, '-data', data,
                    '-CAfile', join(pki.dir, 'root.crt'), '-attime', String(at(seconds).getTime() / 1000),
                ], { stdio: 'pipe', timeout: 10000 });
                const validationDate = at(seconds + 5);
                const { report, lines } = await validate(pdf, false, true, { chain: 'tsa', validationDate });
                stamps.push(`timestamp DOCUMENT_TIMESTAMP true true true 1 ${index + 1} ${hasNewEvidence ? 3 : 2} ${at(seconds).getTime()}`);
                const oldStatus = expired ? 'INDETERMINATE OUT_OF_BOUNDS_NOT_REVOKED' : 'PASSED null';
                expect(lines, createHash('sha256').update(pdf).digest('hex')).toEqual([
                    modified ? 'signature Signature1 PAdES_BASELINE_LTA TOTAL_FAILED HASH_FAILURE false true' : approval('B-LTA'),
                    `best Signature1 ${modified ? validationDate.getTime() : start}`,
                    'evidence Mario Rossi RSA OCSP GOOD -', 'evidence Short TSA OCSP GOOD -',
                    'revocation OCSP true', 'revocation OCSP true',
                    ...(hasNewEvidence ? ['evidence NodePades Test TSA OCSP GOOD -', 'revocation OCSP true'] : []),
                    `timestamp SIGNATURE_TIMESTAMP true true true 1 0 0 ${start}`,
                    `validation SIGNATURE_TIMESTAMP ${start} ${oldStatus}`,
                    ...stamps,
                    ...times.slice(0, index + 1).map((offset, i) => {
                        const status = i === 0 ? oldStatus : gap ? 'INDETERMINATE CERTIFICATE_CHAIN_GENERAL_FAILURE' : 'PASSED null';
                        return `validation DOCUMENT_TIMESTAMP ${at(offset).getTime()} ${status}`;
                    }),
                ].sort());
                expect(report.status).toBe(modified ? 'TOTAL_FAILED' : gap ? 'INDETERMINATE' : 'TOTAL_PASSED');
                const [signature, ...documents] = report.signatures;
                expect(signature?.status).toBe(modified ? 'TOTAL_FAILED' : 'TOTAL_PASSED');
                if (modified) expect(signature?.subIndication).toBe('HASH_FAILURE');
                else expect(signature?.bestSignatureTime).toEqual(at(0));
                expect(documents).toHaveLength(index + 1);
                for (const [i, doc] of documents.entries()) {
                    const reason = gap && i === 1 ? 'TRY_LATER' : undefined;
                    expect(doc).toMatchObject({
                        isDocTimestamp: true,
                        signerCertificate: { fingerprint256: parseCertificate(i === 0 ? first.tsaCertPem : pki.tsaCertPem).fingerprint256 },
                        timestamp: { genTime: at(times[i]!) },
                        status: reason ? 'INDETERMINATE' : 'TOTAL_PASSED', subIndication: reason,
                        bestSignatureTime: reason ? undefined : at(times[i]!),
                    });
                }
                if (expired) expect(signature?.timestamp).toMatchObject({ valid: true, genTime: at(0) });
            }
        });
    });

    it('checks ECDSA with embedded OCSP and object streams', async () => {
        const doc = await PDFDocument.create();
        doc.addPage();
        const pdf = await signPdf(Buffer.from(await doc.save()), {
            ...options(true), level: 'B-LT',
            revocationProvider: {
                async collectValidationData(certs) {
                    const ocsps = [pki.ecSignerCertPem, pki.tsaCertPem].map(cert =>
                        createSignedOcspResponse(pki, cert, 'good', date));
                    return { certs, ocsps, crls: [] };
                },
            },
        });
        const { report, lines } = await validate(pdf, false);
        expect(lines).toEqual([approval('B-LT'), signatureTime(), 'revocation OCSP true', 'revocation OCSP true'].sort());
        expect(report).toMatchObject({ overallLevel: 'B-LT', status: 'TOTAL_PASSED', dssCounts: { ocsps: 2, crls: 0 } });
    });

    it('checks multiple signers', async () => {
        const first = await signPdf(createClassicPdf(), { ...options(), level: 'B-B' });
        const second = await signPdf(first, { ...options(true), level: 'B-B' });
        const { report, lines } = await validate(second, true);
        expect(lines).toEqual([approval('B-B'), approval('B-B', 'Signature2'), crl].sort());
        expect(report.signatures.map(sig => [sig.fieldName, sig.status])).toEqual([
            ['Signature1', 'TOTAL_PASSED'], ['Signature2', 'TOTAL_PASSED'],
        ]);
    });

    it('distinguishes missing trust, missing revocation and modified content', async () => {
        const pdf = await signPdf(createClassicPdf(), { ...options(), level: 'B-B' });
        const untrusted = await validate(pdf, true, false);
        expect(untrusted.lines).toEqual([
            'signature Signature1 PAdES_BASELINE_B INDETERMINATE NO_CERTIFICATE_CHAIN_FOUND true false',
        ]);
        expect(untrusted.report).toMatchObject({
            status: 'INDETERMINATE', signatures: [{ subIndication: 'NO_CERTIFICATE_CHAIN_FOUND' }],
        });
        const missing = await validate(pdf, false);
        expect(missing.lines).toEqual([
            'signature Signature1 PAdES_BASELINE_B INDETERMINATE CERTIFICATE_CHAIN_GENERAL_FAILURE true true',
        ]);
        expect(missing.report).toMatchObject({
            status: 'INDETERMINATE', overallLevel: 'B-B', signatures: [{ subIndication: 'TRY_LATER' }],
        });
        alterContent(pdf);
        const modified = await validate(pdf, true);
        expect(modified.lines).toEqual([crl, 'signature Signature1 PAdES_BASELINE_B TOTAL_FAILED HASH_FAILURE false true']);
        expect(modified.report).toMatchObject({
            status: 'TOTAL_FAILED', signatures: [{ subIndication: 'HASH_FAILURE' }],
        });
    });

    it('does not let a valid archive timestamp rescue a modified approval', async () => {
        const pdf = await signPdf(createClassicPdf(), { ...options(), level: 'B-LT' });
        alterContent(pdf);
        const stamped = await addDocTimestamp(pdf, { tsa: options().tsa });
        const { report, lines } = await validate(stamped, false);
        expect(lines).toEqual([
            'signature Signature1 PAdES_BASELINE_LTA TOTAL_FAILED HASH_FAILURE false true',
            signatureTime(), archive(), crl,
        ].sort());
        expect(report).toMatchObject({
            status: 'TOTAL_FAILED', signatures: [{ subIndication: 'HASH_FAILURE' }, { isDocTimestamp: true, valid: true }],
        });
    });

    it.each([false, true])('checks a revoked signer with content timestamp: %s', async includeContentTimestamp => {
        const pdf = await signPdf(createClassicPdf(), {
            ...options(), level: 'B-LT', includeContentTimestamp,
            revocationProvider: {
                async collectValidationData(certs) {
                    return { certs, crls: [pki.revokedRsaCrlDer], ocsps: [] };
                },
            },
        });
        const { report, lines } = await validate(pdf, false);
        const status = includeContentTimestamp ? 'TOTAL_FAILED' : 'INDETERMINATE';
        const subIndication = includeContentTimestamp ? 'REVOKED' : 'REVOKED_NO_POE';
        const expected = [
            `signature Signature1 PAdES_BASELINE_LT ${status} ${subIndication} true true`,
            signatureTime(includeContentTimestamp ? 1 : 0), crl,
        ];
        if (includeContentTimestamp) expected.push(`timestamp CONTENT_TIMESTAMP true true true 0 0 0 ${date.getTime()}`);
        expect(lines).toEqual(expected.sort());
        expect(report).toMatchObject({
            valid: false, status, signatures: [{ subIndication, revocationStatus: 'revoked' }],
        });
    });

    it.each([0, 1])('checks revocation %i seconds after signature proof', async offset => {
        const revokedAt = new Date(date.getTime() + offset * 1000);
        const pdf = await signPdf(createClassicPdf(), {
            ...options(), level: 'B-LT',
            revocationProvider: {
                async collectValidationData(certs) {
                    return { certs, crls: [], ocsps: [
                        createSignedOcspResponse(pki, pki.rsaSignerCertPem, 'revoked', revokedAt),
                        createSignedOcspResponse(pki, pki.tsaCertPem, 'good', date),
                    ] };
                },
            },
        });
        const { report, lines } = await validate(pdf, false);
        expect(lines).toEqual([
            offset === 0 ? 'signature Signature1 PAdES_BASELINE_LT INDETERMINATE REVOKED_NO_POE true true' : approval('B-LT'),
            signatureTime(), 'revocation OCSP true', 'revocation OCSP true',
        ].sort());
        expect(report.status).toBe(offset === 0 ? 'INDETERMINATE' : 'TOTAL_PASSED');
    });

    it('verifies a DSS-produced B-B signature', async () => {
        writeFileSync(join(pki.dir, 'input.pdf'), createClassicPdf());
        const key = createPrivateKey(pki.rsaSignerKeyPem).export({ type: 'pkcs8', format: 'der' });
        writeFileSync(join(pki.dir, 'sample.pk8'), key, { mode: 0o600 });
        await dss('sign', pki.dir);
        const pdf = readFileSync(join(pki.dir, 'signed.pdf'));
        const report = verifyPdf(pdf, { trustedCertificates: [pki.rootCertPem] });
        expect(report.signatures[0]?.errors).toEqual([]);
        expect(report.valid).toBe(true);
        expect(report.status).toBe('TOTAL_PASSED');
        expect(report.signatures).toHaveLength(1);
        expect(report.overallLevel).toBe('B-B');
    });
});
