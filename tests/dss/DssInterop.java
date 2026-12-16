import eu.europa.esig.dss.enumerations.Context;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.Level;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SubContext;
import eu.europa.esig.dss.i18n.I18nProvider;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.model.policy.ValidationPolicy;
import eu.europa.esig.dss.policy.EtsiValidationPolicy;
import eu.europa.esig.dss.policy.ValidationPolicyFacade;
import eu.europa.esig.dss.policy.jaxb.LevelConstraint;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.pades.PAdESSignatureParameters;
import eu.europa.esig.dss.pades.signature.PAdESService;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.spi.x509.revocation.crl.ExternalResourcesCRLSource;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.policy.ValidationPolicyLoader;
import eu.europa.esig.dss.validation.process.bbb.xcv.rfc.RevocationFreshnessChecker;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Date;
import java.util.Locale;

public class DssInterop {
    public static void main(String[] args) throws Exception {
        if (args[0].equals("sign")) {
            signSample(Path.of(args[1]));
            return;
        }
        var verifier = new CommonCertificateVerifier();
        var roots = new CommonTrustedCertificateSource();
        roots.addCertificate(DSSUtils.loadCertificate(new File(args[1])));
        verifier.setTrustedCertSources(roots);
        boolean enforceNextUpdate = args.length == 4 && args[3].equals("--next-update");
        boolean history = enforceNextUpdate || (args.length == 4 && args[3].equals("--history"));
        boolean inspectTsa = history || (args.length == 4 && args[3].equals("--tsa"));
        boolean inspectChain = inspectTsa || (args.length == 4 && args[3].equals("--chain"));
        if (args.length == 4 && !inspectChain) {
            verifier.setCrlSource(new ExternalResourcesCRLSource(new FileDocument(args[3])));
        }
        var validator = SignedDocumentValidator.fromDocument(new FileDocument(args[0]));
        validator.setCertificateVerifier(verifier);
        var validationTime = new Date(Long.parseLong(args[2]));
        validator.setValidationTime(validationTime);
        var policy = history ? historyPolicy(enforceNextUpdate) : null;
        var reports = history ? validator.validateDocument(policy) : validator.validateDocument();
        var simple = reports.getSimpleReport();
        var diagnostic = reports.getDiagnosticData();
        if (history) {
            var age = policy.getRevocationFreshnessConstraint(Context.TIMESTAMP, SubContext.SIGNING_CERT);
            var next = policy.getRevocationFreshnessNextUpdateConstraint(Context.TIMESTAMP, SubContext.SIGNING_CERT);
            System.out.printf("policy %s %s%n", age == null ? "-" : age.getLevel(), next == null ? "-" : next.getLevel());
            var i18n = new I18nProvider(Locale.ROOT);
            for (var cert : diagnostic.getUsedCertificates()) {
                if (diagnostic.getTimestampList().stream()
                        .noneMatch(ts -> cert.getId().equals(ts.getSigningCertificate().getId()))) continue;
                for (var evidence : cert.getCertificateRevocationData()) {
                    var result = new RevocationFreshnessChecker(i18n, evidence, validationTime,
                        Context.TIMESTAMP, SubContext.SIGNING_CERT, policy).execute().getConclusion();
                    System.out.printf(Locale.ROOT, "freshness %s %d %d %s %s%n", cert.getCommonName(),
                        evidence.getThisUpdate().getTime(), evidence.getNextUpdate().getTime(),
                        result.getIndication(), result.getSubIndication());
                }
            }
        }
        if (inspectChain) {
            for (var cert : diagnostic.getUsedCertificates()) {
                for (var evidence : cert.getCertificateRevocationData()) {
                    var revokedAt = evidence.getRevocationDate();
                    System.out.printf(Locale.ROOT, "evidence %s %s %s %s%n", cert.getCommonName(),
                        evidence.getRevocationType(), evidence.getStatus(), revokedAt == null ? "-" : revokedAt.getTime());
                }
            }
        }
        for (var id : simple.getSignatureIdList()) {
            var sig = diagnostic.getSignatureById(id);
            if (inspectTsa) {
                System.out.printf(Locale.ROOT, "best %s %d%n", sig.getFirstFieldName(), simple.getBestSignatureTime(id).getTime());
            }
            System.out.printf("signature %s %s %s %s %s %s%n", sig.getFirstFieldName(),
                simple.getSignatureFormat(id).name(), simple.getIndication(id), simple.getSubIndication(id),
                sig.isSignatureIntact(), sig.isTrustedChain());
        }
        for (var ts : diagnostic.getTimestampList()) {
            if (inspectTsa) {
                var detailed = reports.getDetailedReport();
                System.out.printf(Locale.ROOT, "validation %s %d %s %s%n", ts.getType(), ts.getProductionTime().getTime(),
                    detailed.getBasicTimestampValidationIndication(ts.getId()),
                    detailed.getBasicTimestampValidationSubIndication(ts.getId()));
                if (history) {
                    var sliding = detailed.getBasicBuildingBlockById(ts.getId()).getVTS();
                    var control = sliding == null ? null : sliding.getControlTime();
                    System.out.printf(Locale.ROOT, "archive %d %s %s %s%n", ts.getProductionTime().getTime(),
                        detailed.getArchiveDataTimestampValidationIndication(ts.getId()),
                        detailed.getArchiveDataTimestampValidationSubIndication(ts.getId()),
                        control == null ? "-" : control.getTime());
                }
            }
            System.out.printf(Locale.ROOT, "timestamp %s %s %s %s %d %d %d %d%n", ts.getType(), ts.isMessageImprintDataIntact(),
                ts.isSignatureValid(), ts.isTrustedChain(), ts.getTimestampedSignatures().size(),
                ts.getTimestampedTimestamps().size(), ts.getTimestampedRevocations().size(),
                ts.getProductionTime().getTime());
        }

        for (var rev : diagnostic.getAllRevocationData()) {
            System.out.printf("revocation %s %s%n", rev.getRevocationType(), rev.isSignatureValid());
        }
    }

    private static ValidationPolicy historyPolicy(boolean enforceNextUpdate) throws Exception {
        if (!enforceNextUpdate) return ValidationPolicyLoader.fromDefaultValidationPolicy().create();
        try (var xml = DssInterop.class.getResourceAsStream("/policy/constraint.xml")) {
            var constraints = ValidationPolicyFacade.newFacade().unmarshall(xml);
            var rule = new LevelConstraint();
            rule.setLevel(Level.FAIL);
            var tsa = constraints.getTimestamp().getBasicSignatureConstraints().getSigningCertificate();
            // DSS selects the nextUpdate rule only when the fixed-age rule is absent, not IGNORE.
            tsa.setRevocationFreshness(null);
            tsa.setRevocationFreshnessNextUpdate(rule);
            return ValidationPolicyLoader.fromValidationPolicy(new EtsiValidationPolicy(constraints)).create();
        }
    }

    private static void signSample(Path dir) throws Exception {
        var service = new PAdESService(new CommonCertificateVerifier());
        var pdf = new FileDocument(dir.resolve("input.pdf").toFile());
        var params = new PAdESSignatureParameters();
        params.setSignatureLevel(SignatureLevel.PAdES_BASELINE_B);
        params.setDigestAlgorithm(DigestAlgorithm.SHA256);
        params.setSigningCertificate(DSSUtils.loadCertificate(dir.resolve("rsa.crt").toFile()));
        var key = new PKCS8EncodedKeySpec(Files.readAllBytes(dir.resolve("sample.pk8")));
        var signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(KeyFactory.getInstance("RSA").generatePrivate(key));
        signer.update(service.getDataToSign(pdf, params).getBytes());
        var signature = new SignatureValue(SignatureAlgorithm.RSA_SHA256, signer.sign());
        service.signDocument(pdf, params, signature).save(dir.resolve("signed.pdf").toString());
    }
}
