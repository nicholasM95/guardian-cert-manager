package be.nicholasmeyers.guardian.cert.manager.service;

import be.nicholasmeyers.guardian.cert.manager.config.ApplicationConfig;
import be.nicholasmeyers.guardian.cert.manager.config.ApplicationProperties;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateEntity;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Optional;

@Service
public class CreateNewCertificateService {

    private static final Logger log = LoggerFactory.getLogger(CreateNewCertificateService.class);

    private final CertificateRepository certificateRepository;
    private final ApplicationProperties applicationProperties;
    private final CertificateIssuer certificateIssuer;

    public CreateNewCertificateService(CertificateRepository certificateRepository, ApplicationProperties applicationProperties,
                                       CertificateIssuer certificateIssuer) {
        this.certificateRepository = certificateRepository;
        this.applicationProperties = applicationProperties;
        this.certificateIssuer = certificateIssuer;
    }

    public void createNewCertificate() {
        log.info("Creating new certificate");
        List<String> domains = applicationProperties.getConfig().stream().map(ApplicationConfig::getHost).toList();

        domains.forEach(domain -> {
            Optional<CertificateEntity> existingCertificate = certificateRepository.findByDomain(domain);
            if (existingCertificate.isEmpty()) {
                log.info("Creating certificate for domain: {}", domain);
                try {
                    certificateIssuer.issue(domain);
                } catch (Exception e) {
                    log.error("Error creating certificate for domain: {}", domain, e);
                }
            }
        });

        log.info("Creating new certificate done");
    }
}
