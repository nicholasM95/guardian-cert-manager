package be.nicholasmeyers.guardian.cert.manager.service;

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

    public RenewCertService(CertificateRepository certificateRepository) {
        this.certificateRepository = certificateRepository;
    }

    public void renewCert() {
        List<CertificateEntity> certs = certificateRepository.findAll();
        certs.forEach(cert -> {
            log.info("Check if renewal certificate for domain: {} is needed", cert.getDomain());
            if (Instant.now().isAfter(cert.getExpiryDate().minus(14, ChronoUnit.DAYS))) {
                log.info("Renewing certificate for domain: {}", cert.getDomain());
            } else {
                log.info("Certificate for domain: {} is not expired yet", cert.getDomain());
            }
        });
    }
}
