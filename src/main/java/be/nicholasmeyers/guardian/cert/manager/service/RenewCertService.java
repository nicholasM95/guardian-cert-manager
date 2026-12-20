package be.nicholasmeyers.guardian.cert.manager.service;

import be.nicholasmeyers.guardian.cert.manager.config.RenewalPropertiesConfig;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateEntity;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

@Service
public class RenewCertService {

    private static final Logger log = LoggerFactory.getLogger(RenewCertService.class);
    private final CertificateRepository certificateRepository;
    private final RenewalPropertiesConfig renewalPropertiesConfig;

    public RenewCertService(CertificateRepository certificateRepository, RenewalPropertiesConfig renewalPropertiesConfig) {
        this.certificateRepository = certificateRepository;
        this.renewalPropertiesConfig = renewalPropertiesConfig;
    }

    public void renewCert() {
        List<CertificateEntity> certs = certificateRepository.findAll();
        certs.forEach(cert -> {
            log.debug("Check if renewal certificate for domain: {} is needed", cert.getDomain());
            if (isRenewalDue(cert)) {
                log.info("Renewing certificate for domain: {}", cert.getDomain());
            } else {
                log.debug("Certificate for domain: {} is not expired yet", cert.getDomain());
            }
        });
    }

    boolean isRenewalDue(CertificateEntity cert) {
        Instant renewalThreshold = cert.getExpiryDate().minus(renewalPropertiesConfig.daysBeforeExpiry(), ChronoUnit.DAYS);
        return Instant.now().isAfter(renewalThreshold);
    }
}
