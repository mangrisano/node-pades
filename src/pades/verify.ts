import { createHash } from 'node:crypto';
import { parseCertificate, type ParsedCertificate } from '../asn1/x509.js';
import {
    parseCmsSignedData,
    verifyCmsCrypto,
    verifyEssCertId,
    verifyTimestampToken,
} from '../cms/parser.js';
import { extractSignedBytes } from '../pdf/incremental.js';
import {
    extractDssInfo,
    extractDssStreams,
    extractExistingSignatures,
    parsePdfDocument,
} from '../pdf/parser.js';
import {
    verifyCrlForCertificate,
    verifyOcspForCertificate,
    type RevocationCheckResult,
} from '../revocation/verify.js';
import type {
    PadesLevel,
    SignatureVerificationDetail,
    TimestampVerificationDetail,
    VerificationResult,
    VerifyPdfOptions,
} from './types.js';

const LEVEL_RANK: Record<PadesLevel, number> = {
    'B-B': 1,
    'B-T': 2,
    'B-LT': 3,
    'B-LTA': 4,
};

/**
 * Verifies all PAdES signatures and RFC 3161 Document Time-Stamps in a PDF document.
 */
export function verifyPdf(pdf: Buffer, options: VerifyPdfOptions = {}): VerificationResult {
    const doc = parsePdfDocument(pdf);
    const extracted = extractExistingSignatures(doc);
    const dss = extractDssInfo(doc);
    const hasDss = Boolean(dss.dssRef);
    const dssHasRevocationData = dss.ocspsRefs.length > 0 || dss.crlsRefs.length > 0;
    const dssStreams = hasDss ? extractDssStreams(doc, dss) : { certs: [], ocsps: [], crls: [] };
    const dssParsedCerts: ParsedCertificate[] = [];
    for (const der of dssStreams.certs) {
        try {
            dssParsedCerts.push(parseCertificate(der));
        } catch {
            // ignore malformed cert in DSS
        }
    }

    const trustAnchors: ParsedCertificate[] = (options.trustedCertificates ?? []).map((c) =>
        parseCertificate(c),
    );

    const details: SignatureVerificationDetail[] = [];

    for (let i = 0; i < extracted.length; i++) {
        const sig = extracted[i]!;
        const errors: string[] = [];
        const warnings: string[] = [];

        const isDocTimestamp =
            sig.type === 'DocTimeStamp' || sig.subFilter === 'ETSI.RFC3161';

        const [o1, l1, o2, l2] = sig.byteRange;
        const brEnd = o2 + l2;
        const byteRangeBoundsValid =
            o1 === 0 && l1 > 0 && o2 > l1 && l2 > 0 && brEnd <= pdf.length;

        // Check whether ByteRange covers up to EOF (for the last signature) or up to a %%EOF marker
        const coversWholeDocument =
            byteRangeBoundsValid &&
            (brEnd === pdf.length ||
                pdf
                    .subarray(Math.max(0, brEnd - 16), brEnd)
                    .toString('latin1')
                    .includes('%%EOF'));

        if (!byteRangeBoundsValid) {
            errors.push(`Invalid ByteRange [${sig.byteRange.join(', ')}]`);
        } else if (!coversWholeDocument) {
            warnings.push('ByteRange does not end at a PDF %%EOF boundary');
        }

        const signedBytes = byteRangeBoundsValid
            ? extractSignedBytes(pdf, sig.byteRange)
            : Buffer.alloc(0);

        if (isDocTimestamp) {
            const tsRes = byteRangeBoundsValid
                ? verifyTimestampToken(sig.contentsDer, signedBytes)
                : { valid: false, error: 'Invalid ByteRange' };

            const tsDetail: TimestampVerificationDetail = {
                valid: tsRes.valid,
                genTime: tsRes.tstInfo?.genTime,
                hashAlgorithm: tsRes.tstInfo?.hashAlgorithm,
                tsaSubject: tsRes.tsaCert?.subject,
                error: tsRes.error,
            };
            if (!tsRes.valid && tsRes.error) {
                errors.push(tsRes.error);
            }

            let signerCertInfo: SignatureVerificationDetail['signerCertificate'];
            let chainTrusted: boolean | undefined;
            if (tsRes.tsaCert) {
                const refDate = options.validationDate ?? tsRes.tstInfo?.genTime ?? new Date();
                signerCertInfo = buildCertInfo(tsRes.tsaCert, refDate);
                if (trustAnchors.length > 0) {
                    const cms = parseCmsSignedData(sig.contentsDer);
                    chainTrusted = verifyCertChain(tsRes.tsaCert, cms.certificates, trustAnchors);
                    if (!chainTrusted) errors.push('TSA certificate chain is not trusted');
                }
            }

            details.push({
                fieldName: sig.fieldName,
                subFilter: sig.subFilter,
                isDocTimestamp: true,
                valid: byteRangeBoundsValid && tsRes.valid && (chainTrusted ?? true),
                integrityValid: tsRes.valid,
                cryptoValid: tsRes.valid,
                coversWholeDocument,
                essCertIdValid: true,
                signerCertificate: signerCertInfo,
                chainTrusted,
                timestamp: tsDetail,
                byteRange: sig.byteRange,
                errors,
                warnings,
            });
            continue;
        }

        // Standard PAdES / CMS signature
        let integrityValid = false;
        let cryptoValid = false;
        let essCertIdValid = false;
        let signerCertInfo: SignatureVerificationDetail['signerCertificate'];
        let chainTrusted: boolean | undefined;
        let revocationCheck: RevocationCheckResult | undefined;
        let timestampDetail: TimestampVerificationDetail | undefined;

        try {
            const cms = parseCmsSignedData(sig.contentsDer);

            // ETSI EN 319 142-1 §6.3 warning if CMS signing-time is present
            if (cms.signerInfo.signingTime && sig.subFilter === 'ETSI.CAdES.detached') {
                warnings.push(
                    'CMS signing-time attribute is present (discouraged/forbidden by ETSI EN 319 142-1 §6.3)',
                );
            }

            // 1. Verify ByteRange digest against CMS messageDigest
            if (byteRangeBoundsValid && cms.signerInfo.digestAlgorithm && cms.signerInfo.messageDigest) {
                const actualDigest = createHash(cms.signerInfo.digestAlgorithm)
                    .update(signedBytes)
                    .digest();
                integrityValid = actualDigest.equals(cms.signerInfo.messageDigest);
                if (!integrityValid) {
                    errors.push('Document digest mismatch (PDF was modified after signing)');
                }
            } else {
                errors.push('Missing digest algorithm or messageDigest attribute in CMS');
            }

            // 2. Verify cryptographic signature over SignedAttributes
            cryptoValid = verifyCmsCrypto(cms, signedBytes);
            if (!cryptoValid) {
                errors.push('Cryptographic signature verification failed');
            }

            // 3. Verify ESSCertIDv2 / ESSCertID
            essCertIdValid = verifyEssCertId(cms);
            if (!essCertIdValid) {
                warnings.push('Missing or mismatched ESSCertIDv2/ESSCertID attribute');
            }

            // 4. Verify embedded RFC 3161 signature timestamp (PAdES B-T) if present
            if (cms.signerInfo.signatureTimestampTokenDer) {
                const tsRes = verifyTimestampToken(
                    cms.signerInfo.signatureTimestampTokenDer,
                    cms.signerInfo.signatureValue,
                );
                timestampDetail = {
                    valid: tsRes.valid,
                    genTime: tsRes.tstInfo?.genTime,
                    hashAlgorithm: tsRes.tstInfo?.hashAlgorithm,
                    tsaSubject: tsRes.tsaCert?.subject,
                    error: tsRes.error,
                };
                if (!tsRes.valid) {
                    errors.push(`Signature timestamp invalid: ${tsRes.error ?? 'unknown error'}`);
                }
            }

            // 5. Signer certificate validity, RFC 5280 KeyUsage, trust chain & DSS revocation
            if (cms.signerCertificate) {
                const refDate = options.validationDate ?? timestampDetail?.genTime ?? new Date();
                signerCertInfo = buildCertInfo(cms.signerCertificate, refDate);
                if (signerCertInfo.expiredAtValidationTime) {
                    warnings.push('Signer certificate was expired at validation time');
                }
                if (signerCertInfo.notYetValidAtValidationTime) {
                    warnings.push('Signer certificate was not yet valid at validation time');
                }
                // RFC 5280 §4.2.1.3: signer certificate KeyUsage check
                const ku = cms.signerCertificate.keyUsage;
                if (ku && !ku.digitalSignature && !ku.contentCommitment) {
                    errors.push(
                        'Signer certificate KeyUsage permits neither digitalSignature nor contentCommitment/nonRepudiation',
                    );
                }

                const combinedPool = [...cms.certificates, ...dssParsedCerts, ...trustAnchors];
                if (trustAnchors.length > 0) {
                    chainTrusted = verifyCertChain(
                        cms.signerCertificate,
                        combinedPool,
                        trustAnchors,
                    );
                    if (!chainTrusted) {
                        errors.push('Signer certificate chain is not trusted');
                    }
                }

                // 6. Verify revocation status from embedded /DSS OCSP responses and CRLs
                if (dssStreams.ocsps.length > 0 || dssStreams.crls.length > 0) {
                    revocationCheck = checkCertificateRevocation(
                        cms.signerCertificate,
                        combinedPool,
                        dssStreams.ocsps,
                        dssStreams.crls,
                    );
                    if (revocationCheck?.status === 'revoked') {
                        errors.push(
                            `Signer certificate is REVOKED (via ${revocationCheck.source.toUpperCase()}` +
                                (revocationCheck.revocationTime
                                    ? ` at ${revocationCheck.revocationTime.toISOString()}`
                                    : '') +
                                ')',
                        );
                    }
                }
            } else {
                errors.push('Signer certificate not found in CMS SignedData');
            }
        } catch (err) {
            errors.push(`CMS parsing error: ${err instanceof Error ? err.message : String(err)}`);
        }

        const keyUsageOk =
            !errors.some((e) => e.startsWith('Signer certificate KeyUsage'));
        const notRevoked = revocationCheck?.status !== 'revoked';

        const sigValid =
            byteRangeBoundsValid &&
            integrityValid &&
            cryptoValid &&
            keyUsageOk &&
            notRevoked &&
            (timestampDetail ? timestampDetail.valid : true) &&
            (chainTrusted ?? true);

        details.push({
            fieldName: sig.fieldName,
            subFilter: sig.subFilter,
            isDocTimestamp: false,
            valid: sigValid,
            integrityValid,
            cryptoValid,
            coversWholeDocument,
            essCertIdValid,
            signerCertificate: signerCertInfo,
            chainTrusted,
            revocationStatus: revocationCheck?.status,
            revocationSource: revocationCheck?.source,
            docMdpPermission: sig.docMdpPermission,
            reason: sig.reason,
            location: sig.location,
            contactInfo: sig.contactInfo,
            name: sig.name,
            signingDate: sig.signingDate,
            timestamp: timestampDetail,
            byteRange: sig.byteRange,
            errors,
            warnings,
        });
    }

    // Classify detected PAdES level for each signature
    const hasValidDocTimestampAfter = (sigIndex: number): boolean => {
        const sigEnd =
            details[sigIndex]!.byteRange[2] + details[sigIndex]!.byteRange[3];
        return details.some(
            (d, idx) =>
                idx > sigIndex &&
                d.isDocTimestamp &&
                d.valid &&
                d.byteRange[2] + d.byteRange[3] > sigEnd,
        );
    };

    let overallLevel: PadesLevel | undefined;
    for (let i = 0; i < details.length; i++) {
        const d = details[i]!;
        if (d.isDocTimestamp) continue;

        const hasValidTimestamp =
            Boolean(d.timestamp?.valid) || hasValidDocTimestampAfter(i);
        const hasLtv = hasDss && (dssHasRevocationData || dss.certsRefs.length > 0);
        const hasLta = hasLtv && hasValidDocTimestampAfter(i);

        let level: PadesLevel = 'B-B';
        if (hasValidTimestamp) level = 'B-T';
        if (hasValidTimestamp && hasLtv) level = 'B-LT';
        if (hasValidTimestamp && hasLta) level = 'B-LTA';
        d.detectedLevel = level;

        if (!overallLevel || LEVEL_RANK[level] > LEVEL_RANK[overallLevel]) {
            overallLevel = level;
        }
    }

    return {
        valid: details.length > 0 && details.every((d) => d.valid),
        signatures: details,
        hasDss,
        dssCounts: {
            certs: dss.certsRefs.length,
            ocsps: dss.ocspsRefs.length,
            crls: dss.crlsRefs.length,
            vriEntries: dss.vriKeys.length,
        },
        overallLevel,
    };
}

function buildCertInfo(
    cert: ParsedCertificate,
    refDate: Date,
): NonNullable<SignatureVerificationDetail['signerCertificate']> {
    return {
        subject: cert.subject,
        issuer: cert.issuer,
        serialNumber: cert.serialNumberHex,
        validFrom: cert.validFrom,
        validTo: cert.validTo,
        fingerprint256: cert.fingerprint256,
        expiredAtValidationTime: refDate.getTime() > cert.validTo.getTime(),
        notYetValidAtValidationTime: refDate.getTime() < cert.validFrom.getTime(),
    };
}

/**
 * Checks whether a certificate is revoked using cryptographically verified OCSP responses
 * and CRLs from the PDF /DSS dictionary (preferring OCSP over CRL).
 */
function checkCertificateRevocation(
    cert: ParsedCertificate,
    certPool: ParsedCertificate[],
    ocsps: Buffer[],
    crls: Buffer[],
): RevocationCheckResult | undefined {
    const issuer = certPool.find(
        (c) =>
            c.fingerprint256 !== cert.fingerprint256 &&
            cert.x509.checkIssued(c.x509) &&
            cert.x509.verify(c.x509.publicKey),
    );
    if (!issuer) return undefined;

    for (const ocspDer of ocsps) {
        const res = verifyOcspForCertificate(ocspDer, cert, issuer);
        if (res && res.signatureValid && res.status !== 'unknown') {
            return res;
        }
    }

    for (const crlDer of crls) {
        const res = verifyCrlForCertificate(crlDer, cert, issuer);
        if (res && res.signatureValid && res.status !== 'unknown') {
            return res;
        }
    }

    return undefined;
}

/**
 * Walks the certificate chain from `leaf` up to any certificate in `trustAnchors`,
 * enforcing RFC 5280 BasicConstraints (CA:TRUE, pathLenConstraint) and CA KeyUsage (keyCertSign).
 */
function verifyCertChain(
    leaf: ParsedCertificate,
    embedded: ParsedCertificate[],
    trustAnchors: ParsedCertificate[],
): boolean {
    const anchorMap = new Map(trustAnchors.map((a) => [a.fingerprint256, a]));
    const pool = [...embedded, ...trustAnchors];

    const isValidCaIssuer = (ca: ParsedCertificate, intermediatesBelow: number): boolean => {
        if (!ca.isCa) return false;
        if (ca.keyUsage && !ca.keyUsage.keyCertSign) return false;
        if (ca.pathLenConstraint !== undefined && intermediatesBelow > ca.pathLenConstraint) {
            return false;
        }
        return true;
    };

    let current = leaf;
    let intermediatesBelow = 0;
    const visited = new Set<string>();

    while (!visited.has(current.fingerprint256)) {
        visited.add(current.fingerprint256);

        // Directly trusted anchor
        if (anchorMap.has(current.fingerprint256)) {
            return true;
        }

        // Check if issued directly by a trust anchor
        for (const anchor of trustAnchors) {
            if (
                current.x509.checkIssued(anchor.x509) &&
                current.x509.verify(anchor.x509.publicKey) &&
                isValidCaIssuer(anchor, intermediatesBelow)
            ) {
                return true;
            }
        }

        // Otherwise step up to an intermediate CA in pool
        const nextIssuer = pool.find(
            (candidate) =>
                candidate.fingerprint256 !== current.fingerprint256 &&
                !visited.has(candidate.fingerprint256) &&
                isValidCaIssuer(candidate, intermediatesBelow) &&
                current.x509.checkIssued(candidate.x509) &&
                current.x509.verify(candidate.x509.publicKey),
        );
        if (!nextIssuer) {
            return false;
        }
        current = nextIssuer;
        intermediatesBelow++;
    }

    return false;
}
