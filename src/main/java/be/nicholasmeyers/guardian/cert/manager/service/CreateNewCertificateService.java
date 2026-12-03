package be.nicholasmeyers.guardian.cert.manager.service;

import be.nicholasmeyers.guardian.cert.manager.config.ApplicationConfig;
import be.nicholasmeyers.guardian.cert.manager.config.ApplicationProperties;
import be.nicholasmeyers.guardian.cert.manager.config.DirectoryPropertiesConfig;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateEntity;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateRepository;
import be.nicholasmeyers.guardian.cert.manager.repository.ChallengeEntity;
import be.nicholasmeyers.guardian.cert.manager.repository.ChallengeRepository;
import org.shredzone.acme4j.Account;
import org.shredzone.acme4j.Authorization;
import org.shredzone.acme4j.Certificate;
import org.shredzone.acme4j.Order;
import org.shredzone.acme4j.Status;
import org.shredzone.acme4j.challenge.Http01Challenge;
import org.shredzone.acme4j.util.CSRBuilder;
import org.shredzone.acme4j.util.KeyPairUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.io.FileWriter;
import java.io.IOException;
import java.io.Writer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

@Service
public class CreateNewCertificateService {

    private static final Logger log = LoggerFactory.getLogger(CreateNewCertificateService.class);

    private final ChallengeRepository challengeRepository;
    private final CertificateRepository certificateRepository;
    private final DirectoryPropertiesConfig directoryPropertiesConfig;
    private final ApplicationProperties applicationProperties;
    private final Account account;

    public CreateNewCertificateService(ChallengeRepository challengeRepository, CertificateRepository certificateRepository,
                                       DirectoryPropertiesConfig directoryPropertiesConfig, ApplicationProperties applicationProperties,
                                       Account account) {
        this.challengeRepository = challengeRepository;
        this.certificateRepository = certificateRepository;
        this.directoryPropertiesConfig = directoryPropertiesConfig;
        this.applicationProperties = applicationProperties;
        this.account = account;
    }

    public void createNewCertificate() {
        log.info("Creating new certificate");
        List<String> domains = applicationProperties.getConfig().stream().map(ApplicationConfig::getHost).toList();

        domains.forEach(domain -> {
            Optional<CertificateEntity> existingCertificate = certificateRepository.findByDomain(domain);
            if (existingCertificate.isEmpty()) {
                log.info("Creating certificate for domain: {}", domain);
                try {
                    requestCertificate(domain);
                } catch (Exception e) {
                    log.error("Error creating certificate for domain: {}", domain, e);
                }
            }
        });

        log.info("Creating new certificate done");
    }

    private void requestCertificate(String domain) throws Exception {
        log.info("Starting certificate request for domain: {}", domain);

        Order order = account.newOrder().domain(domain).create();

        for (Authorization auth : order.getAuthorizations()) {
            processAuthorization(auth);
        }

        KeyPair domainKeyPair = KeyPairUtils.createKeyPair(2048);

        CSRBuilder csrBuilder = new CSRBuilder();
        csrBuilder.addDomain(domain);
        csrBuilder.sign(domainKeyPair);

        order.execute(csrBuilder.getEncoded());

        // TODO max tries
        while (order.getStatus() != Status.VALID && order.getStatus() != Status.INVALID) {
            Thread.sleep(3000);
            log.info("Certificate request status: {}", order.getStatus());
            order.fetch();
        }

        log.info("Certificate request completed for domain: {} -- status {}", domain, order.getStatus());
        if (order.getStatus() == Status.VALID) {
            Certificate certificate = order.getCertificate();

            List<X509Certificate> certChain = certificate.getCertificateChain();
            saveFullCertificateChain(domain, certChain, domainKeyPair);
        }
    }

    private void processAuthorization(Authorization auth) throws Exception {
        log.info("Processing authorization for domain: {}", auth.getIdentifier().getDomain());

        Optional<Http01Challenge> challenge = auth.findChallenge(Http01Challenge.TYPE);
        if (challenge.isEmpty()) {
            throw new RuntimeException("No HTTP-01 challenge found");
        }

        String domain = auth.getIdentifier().getDomain();
        String token = challenge.get().getToken();
        String authorization = challenge.get().getAuthorization();

        challengeRepository.save(new ChallengeEntity(token, authorization));

        log.info("Challenge stored for domain {} with token: {}", domain, token);

        try {
            challenge.get().trigger();

            while (challenge.get().getStatus() != Status.VALID && challenge.get().getStatus() != Status.INVALID) {
                Thread.sleep(3000);
                log.info("Challenge status: {}", challenge.get().getStatus());
                challenge.get().fetch();
            }
        } finally {
            challengeRepository.deleteByToken(token);
        }

        if (challenge.get().getStatus() != Status.VALID) {
            String error = challenge.get().getError().map(Object::toString).orElse("no error details provided");
            throw new IllegalStateException("Challenge failed for domain " + domain + ": " + error);
        }

        log.info("Challenge completed successfully for domain: {}", domain);
    }

    private void saveFullCertificateChain(String domain, List<X509Certificate> certChain, KeyPair keyPair) throws Exception {
        Path domainDir = Paths.get(directoryPropertiesConfig.certificatesPath(), domain);
        Files.createDirectories(domainDir);

        Path certPath = domainDir.resolve("certificate.crt");
        try (FileWriter fw = new FileWriter(certPath.toFile())) {
            for (X509Certificate cert : certChain) {
                writeCertificatePem(cert, fw);
            }
        }

        Path keyPath = domainDir.resolve("private.key");
        try (FileWriter fw = new FileWriter(keyPath.toFile())) {
            KeyPairUtils.writeKeyPair(keyPair, fw);
        }
        log.info("Certificate and key saved for domain: {}", domain);
    }

    private void writeCertificatePem(X509Certificate certificate, Writer writer) throws IOException, CertificateEncodingException {
        writer.write("-----BEGIN CERTIFICATE-----\n");
        writer.write(Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(certificate.getEncoded()));
        writer.write("\n-----END CERTIFICATE-----\n");
        writer.flush();
    }
}
