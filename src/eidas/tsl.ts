import { parseCertificate, type ParsedCertificate } from '../asn1/x509.js';
import type { EidasQualificationLevel } from '../pades/types.js';

export interface TslQualificationRule {
    /** Exact qualifier URIs from `<Qualifiers><Qualifier uri="..."/>` */
    qualifierUris: string[];
    /** Per-PolicySet OID lists from `<CriteriaList><PolicySet>` (each set requires ALL its OIDs) */
    policySets: string[][];
    /** CriteriaList assert attribute ('all' | 'atLeastOne' | 'none') */
    assertMode: 'all' | 'atLeastOne' | 'none';
    /** True if CriteriaList contains non-PolicySet criteria (e.g. KeyUsage/OtherCriteria) we don't evaluate */
    hasUnsupportedCriteria: boolean;
}

export interface TslServiceHistoryEntry {
    status: string;
    isGranted: boolean;
    startingTime?: Date;
}

export interface TslServiceQualifiers {
    /** Service-level AdditionalServiceInformation: issues qualified electronic signatures (ForESig) */
    qcForESig: boolean;
    /** Service-level AdditionalServiceInformation: issues qualified electronic seals (ForESeal) */
    qcForESeal: boolean;
}

export interface ParsedTslService {
    /** ServiceTypeIdentifier URI (e.g. http://uri.etsi.org/TrstSvc/Svctype/CA/QC) */
    serviceType: string;
    /** Current ServiceStatus URI (e.g. http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted) */
    status: string;
    /** Current StatusStartingTime, if present */
    startingTime?: Date;
    /** True when current status is granted / underSupervision / accredited */
    isGranted: boolean;
    /** True when serviceType is CA/QC */
    isQualifiedCa: boolean;
    /** True when serviceType is TSA/QTST */
    isQualifiedTsa: boolean;
    /** X.509 service digital identity certificates (scoped strictly to <ServiceDigitalIdentity>) */
    certificates: ParsedCertificate[];
    /** Service-level AdditionalServiceInformation flags (ForESig / ForESeal) */
    qualifiers: TslServiceQualifiers;
    /** Per-certificate QualificationElement rules with CriteriaList (ETSI TS 119 612 §5.5.9.2) */
    qualificationRules: TslQualificationRule[];
    /** Historical status instances from <ServiceHistory> (ETSI TS 119 612 §5.5.10) */
    history: TslServiceHistoryEntry[];
}

export interface ParsedTrustedList {
    /** Territory code (e.g. 'IT', 'DE', 'EU'), if present */
    schemeTerritory?: string;
    /** TSL sequence number, if present */
    sequenceNumber?: number;
    /** TSL NextUpdate timestamp, if present */
    nextUpdate?: Date;
    /** Parsed trust services */
    services: ParsedTslService[];
}

const GRANTED_STATUS_SUFFIXES = [
    '/svcstatus/granted',
    '/svcstatus/undersupervision',
    '/svcstatus/accredited',
];

function stripXmlCommentsAndCdata(xml: string): string {
    return xml
        .replace(/<!--[\s\S]*?-->/g, '')
        .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1');
}

function extractTagText(xml: string, localName: string): string | undefined {
    const re = new RegExp(
        `<(?:[A-Za-z0-9_.-]+:)?${localName}\\b[^>]*>([\\s\\S]*?)<\\/(?:[A-Za-z0-9_.-]+:)?${localName}>`,
        'i',
    );
    const m = re.exec(xml);
    return m ? m[1]!.trim() : undefined;
}

function extractAllTagBlocks(xml: string, localName: string): string[] {
    const re = new RegExp(
        `<(?:[A-Za-z0-9_.-]+:)?${localName}\\b[^>]*>([\\s\\S]*?)<\\/(?:[A-Za-z0-9_.-]+:)?${localName}>`,
        'gi',
    );
    const out: string[] = [];
    let m: RegExpExecArray | null;
    while ((m = re.exec(xml)) !== null) {
        out.push(m[1]!);
    }
    return out;
}

function parseIsoDate(raw: string | undefined): Date | undefined {
    if (!raw) return undefined;
    const d = new Date(raw.trim());
    return Number.isNaN(d.getTime()) ? undefined : d;
}

function isGrantedServiceStatus(statusUri: string): boolean {
    const lower = statusUri.trim().toLowerCase();
    return GRANTED_STATUS_SUFFIXES.some((s) => lower.endsWith(s));
}

function uriEndsWith(uri: string, suffix: string): boolean {
    return uri.trim().toLowerCase().endsWith(suffix.toLowerCase());
}

/**
 * Evaluates whether a TSL service was in a granted state at `refDate`,
 * consulting current `ServiceInformation` + `ServiceHistoryInstance` intervals (ETSI TS 119 612 §5.5.10).
 */
export function isTslServiceGrantedAt(service: ParsedTslService, refDate: Date): boolean {
    const timeline: TslServiceHistoryEntry[] = [
        { status: service.status, isGranted: service.isGranted, startingTime: service.startingTime },
        ...service.history,
    ];
    const dated = timeline.filter((e) => e.startingTime !== undefined);
    if (dated.length === 0) {
        return service.isGranted;
    }
    // Sort newest startingTime first; first entry with startingTime <= refDate governs refDate
    dated.sort((a, b) => b.startingTime!.getTime() - a.startingTime!.getTime());
    const refMs = refDate.getTime();
    for (const entry of dated) {
        if (entry.startingTime!.getTime() <= refMs) {
            return entry.isGranted;
        }
    }
    return false;
}

/**
 * Parses an ETSI TS 119 612 Trust Service Status List (EU / National TSL XML)
 * without external XML dependencies.
 * Note: Callers MUST verify the XMLDSig authenticity of raw TSL XML against the EU LOTL
 * before passing it as a trust source.
 */
export function parseEtsiTrustedList(input: Buffer | string): ParsedTrustedList {
    const rawXml = Buffer.isBuffer(input) ? input.toString('utf8') : input;
    const xml = stripXmlCommentsAndCdata(rawXml);
    const schemeTerritory = extractTagText(xml, 'SchemeTerritory');
    const seqStr = extractTagText(xml, 'TSLSequenceNumber');
    const sequenceNumber = seqStr && /^\d+$/.test(seqStr) ? parseInt(seqStr, 10) : undefined;
    const nextUpdateBlock = extractTagText(xml, 'NextUpdate');
    const nextUpdate = parseIsoDate(nextUpdateBlock ? extractTagText(nextUpdateBlock, 'dateTime') ?? nextUpdateBlock : undefined);

    const services: ParsedTslService[] = [];
    for (const serviceXml of extractAllTagBlocks(xml, 'TSPService')) {
        // Strictly require <ServiceInformation> so <ServiceHistory> is never mixed into current status/certs
        const infoXml = extractTagText(serviceXml, 'ServiceInformation');
        if (!infoXml) continue;

        const serviceType = extractTagText(infoXml, 'ServiceTypeIdentifier') ?? '';
        const status = extractTagText(infoXml, 'ServiceStatus') ?? '';
        if (!serviceType || !status) continue;
        const startingTime = parseIsoDate(extractTagText(infoXml, 'StatusStartingTime'));

        // Extract X509Certificate strictly from <ServiceDigitalIdentity>
        const sdiXml = extractTagText(infoXml, 'ServiceDigitalIdentity');
        if (!sdiXml) continue;
        const certs: ParsedCertificate[] = [];
        for (const b64 of extractAllTagBlocks(sdiXml, 'X509Certificate')) {
            const clean = b64.replace(/\s+/g, '');
            if (!clean) continue;
            try {
                certs.push(parseCertificate(Buffer.from(clean, 'base64')));
            } catch {
                // Skip malformed certificate entries
            }
        }
        if (certs.length === 0) continue;

        // Parse <AdditionalServiceInformation> URIs (ForESig / ForESeal)
        const asiUris: string[] = [];
        for (const asiBlock of extractAllTagBlocks(infoXml, 'AdditionalServiceInformation')) {
            for (const u of extractAllTagBlocks(asiBlock, 'URI')) {
                asiUris.push(u.trim());
            }
        }
        const qualifiers: TslServiceQualifiers = {
            qcForESig: asiUris.some((u) => uriEndsWith(u, '/svcinfoext/foresignatures')),
            qcForESeal: asiUris.some((u) => uriEndsWith(u, '/svcinfoext/foreseals')),
        };

        // Parse <QualificationElement> blocks with <Qualifiers> + <CriteriaList> (ETSI TS 119 612 §5.5.9.2)
        const qualificationRules: TslQualificationRule[] = [];
        for (const qeBlock of extractAllTagBlocks(infoXml, 'QualificationElement')) {
            const qualifierUris: string[] = [];
            const qualsBlock = extractTagText(qeBlock, 'Qualifiers') ?? qeBlock;
            const qRe = /<(?:[A-Za-z0-9_.-]+:)?Qualifier\b[^>]*\buri\s*=\s*["']([^"']+)["']/gi;
            let qm: RegExpExecArray | null;
            while ((qm = qRe.exec(qualsBlock)) !== null) {
                qualifierUris.push(qm[1]!.trim());
            }
            if (qualifierUris.length === 0) continue;

            const criteriaMatch =
                /<(?:[A-Za-z0-9_.-]+:)?CriteriaList\b([^>]*)>([\s\S]*?)<\/(?:[A-Za-z0-9_.-]+:)?CriteriaList>/i.exec(
                    qeBlock,
                );
            let assertMode: 'all' | 'atLeastOne' | 'none' = 'all';
            const policySets: string[][] = [];
            let hasUnsupportedCriteria = false;
            if (criteriaMatch) {
                const attrs = criteriaMatch[1] ?? '';
                const body = criteriaMatch[2] ?? '';
                const assertM = /\bassert\s*=\s*["'](all|atLeastOne|none)["']/i.exec(attrs);
                if (assertM) {
                    const mode = assertM[1]!.toLowerCase();
                    assertMode = mode === 'atleastone' ? 'atLeastOne' : mode === 'none' ? 'none' : 'all';
                }
                for (const ps of extractAllTagBlocks(body, 'PolicySet')) {
                    const setOids: string[] = [];
                    for (const oidText of extractAllTagBlocks(ps, 'Identifier')) {
                        const cleaned = oidText.trim().replace(/^urn:oid:/i, '');
                        if (cleaned) setOids.push(cleaned);
                    }
                    if (setOids.length > 0) policySets.push(setOids);
                }
                if (/<(?:[A-Za-z0-9_.-]+:)?(?:KeyUsage|OtherCriteriaList|CriteriaList)\b/i.test(body)) {
                    hasUnsupportedCriteria = true;
                }
            }
            qualificationRules.push({ qualifierUris, policySets, assertMode, hasUnsupportedCriteria });
        }

        // Parse <ServiceHistory><ServiceHistoryInstance> (ETSI TS 119 612 §5.5.10)
        const history: TslServiceHistoryEntry[] = [];
        const histBlock = extractTagText(serviceXml, 'ServiceHistory');
        if (histBlock) {
            for (const inst of extractAllTagBlocks(histBlock, 'ServiceHistoryInstance')) {
                const hStatus = extractTagText(inst, 'ServiceStatus');
                if (!hStatus) continue;
                history.push({
                    status: hStatus,
                    isGranted: isGrantedServiceStatus(hStatus),
                    startingTime: parseIsoDate(extractTagText(inst, 'StatusStartingTime')),
                });
            }
        }

        const typeLower = serviceType.toLowerCase();
        services.push({
            serviceType,
            status,
            startingTime,
            isGranted: isGrantedServiceStatus(status),
            isQualifiedCa: typeLower.endsWith('/svctype/ca/qc'),
            isQualifiedTsa: typeLower.endsWith('/svctype/tsa/qtst'),
            certificates: certs,
            qualifiers,
            qualificationRules,
            history,
        });
    }

    return {
        schemeTerritory,
        sequenceNumber,
        nextUpdate,
        services,
    };
}

function evaluatePolicySets(rule: TslQualificationRule, cert: ParsedCertificate): boolean {
    if (rule.policySets.length === 0) return true;
    const certPolicies = new Set(cert.policyOids);
    // ETSI TS 119 612 §5.5.9.2: each PolicySet matches only if ALL of its policy OIDs are in cert
    const setMatches = (setOids: string[]): boolean => setOids.every((oid) => certPolicies.has(oid));
    if (rule.assertMode === 'all') {
        return rule.policySets.every(setMatches);
    }
    if (rule.assertMode === 'atLeastOne') {
        return rule.policySets.some(setMatches);
    }
    return rule.policySets.every((s) => !setMatches(s));
}

function ruleCanApplyAsDowngrade(rule: TslQualificationRule, cert: ParsedCertificate): boolean {
    if (!rule.hasUnsupportedCriteria) return evaluatePolicySets(rule, cert);
    // Fail-closed for downgrade rules with unsupported criteria unless assert="all" already excludes cert via PolicySet
    if (rule.assertMode === 'all' && rule.policySets.length > 0 && !evaluatePolicySets(rule, cert)) {
        return false;
    }
    return true;
}

/**
 * Resolves effective eIDAS qualification level combining certificate QCStatements (ETSI EN 319 412-5)
 * with matching ETSI TS 119 612 Trusted List service status & QualificationElement rules at `refDate`.
 */
export function resolveEidasQualificationWithTsl(
    cert: ParsedCertificate,
    verifiedChain: ParsedCertificate[] | undefined,
    tslServices: ParsedTslService[],
    refDate: Date = new Date(),
): EidasQualificationLevel {
    const qc = cert.qcStatements;
    let isQualified = Boolean(qc?.isQualified);
    let isQscd = Boolean(qc?.isQscd);
    let qcTypes = [...(qc?.qcTypes ?? [])];

    if (tslServices.length > 0 && verifiedChain && verifiedChain.length > 0) {
        const chainFps = new Set(verifiedChain.map((c) => c.fingerprint256));
        const matchedCaService = tslServices.find(
            (s) =>
                s.isQualifiedCa &&
                isTslServiceGrantedAt(s, refDate) &&
                s.certificates.some((c) => chainFps.has(c.fingerprint256)),
        );
        if (!matchedCaService) {
            return 'AdES';
        }

        // Apply matching QualificationElement rules (ETSI TS 119 612 §5.5.9.2):
        // - Upgrade qualifiers require full criteria evaluation (`!hasUnsupportedCriteria && evaluatePolicySets`)
        // - Downgrade qualifiers (NotQualified, QCNoQSCD) fail closed when criteria are unevaluable
        for (const rule of matchedCaService.qualificationRules) {
            const exactMatch = !rule.hasUnsupportedCriteria && evaluatePolicySets(rule, cert);
            const downgradeMatch = ruleCanApplyAsDowngrade(rule, cert);
            for (const qUri of rule.qualifierUris) {
                if (uriEndsWith(qUri, '/notqualified')) {
                    if (downgradeMatch) return 'AdES';
                } else if (uriEndsWith(qUri, '/qcnoqscd') || uriEndsWith(qUri, '/qcnosscd')) {
                    if (downgradeMatch) isQscd = false;
                } else if (exactMatch) {
                    if (uriEndsWith(qUri, '/qcstatement')) {
                        isQualified = true;
                    } else if (uriEndsWith(qUri, '/qcwithqscd') || uriEndsWith(qUri, '/qcwithsscd')) {
                        isQscd = true;
                    } else if (uriEndsWith(qUri, '/qcforesig') && qcTypes.length === 0) {
                        qcTypes = ['esign'];
                    } else if (uriEndsWith(qUri, '/qcforeseal') && qcTypes.length === 0) {
                        qcTypes = ['eseal'];
                    }
                }
            }
        }

        // Enforce consistency with AdditionalServiceInformation (ForESig / ForESeal) without corrupting QSeal -> QES
        const { qcForESig, qcForESeal } = matchedCaService.qualifiers;
        if (qcTypes.length === 0) {
            if (qcForESeal && !qcForESig) qcTypes = ['eseal'];
            else if (qcForESig && !qcForESeal) qcTypes = ['esign'];
        } else if (qcForESig || qcForESeal) {
            const hasESign = qcTypes.includes('esign');
            const hasESeal = qcTypes.includes('eseal');
            if (hasESeal && !hasESign && !qcForESeal) return 'AdES';
            if (hasESign && !hasESeal && !qcForESig) return 'AdES';
        }
    }

    if (!isQualified) return 'AdES';
    if (isQscd) {
        if (qcTypes.includes('eseal') && !qcTypes.includes('esign')) {
            return 'QSeal';
        }
        if (qcTypes.length === 0 || qcTypes.includes('esign')) {
            return 'QES';
        }
        return 'AdES-QC';
    }
    return 'AdES-QC';
}
