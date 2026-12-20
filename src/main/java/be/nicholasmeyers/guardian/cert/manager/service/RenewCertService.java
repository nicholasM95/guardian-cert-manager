package be.nicholasmeyers.guardian.cert.manager.service;

import be.nicholasmeyers.guardian.cert.manager.config.RenewalPropertiesConfig;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateEntity;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class RenewCertService {

    static final Duration INITIAL_BACKOFF = Duration.ofHours(1);
    static final Duration MAX_BACKOFF = Duration.ofHours(24);

    private static final Logger log = LoggerFactory.getLogger(RenewCertService.class);
    private final CertificateRepository certificateRepository;
    private final RenewalPropertiesConfig renewalPropertiesConfig;
    private final CertificateIssuer certificateIssuer;
    private final Clock clock;
    private final Map<String, RenewalFailure> failures = new ConcurrentHashMap<>();

    @Autowired
    public RenewCertService(CertificateRepository certificateRepository, RenewalPropertiesConfig renewalPropertiesConfig,
                            CertificateIssuer certificateIssuer) {
        this(certificateRepository, renewalPropertiesConfig, certificateIssuer, Clock.systemUTC());
    }

    RenewCertService(CertificateRepository certificateRepository, RenewalPropertiesConfig renewalPropertiesConfig,
                     CertificateIssuer certificateIssuer, Clock clock) {
        this.certificateRepository = certificateRepository;
        this.renewalPropertiesConfig = renewalPropertiesConfig;
        this.certificateIssuer = certificateIssuer;
        this.clock = clock;
    }

    public void renewCert() {
        List<CertificateEntity> certs = certificateRepository.findAll();
        certs.forEach(cert -> {
            log.debug("Check if renewal certificate for domain: {} is needed", cert.getDomain());
            if (isRenewalDue(cert)) {
                renew(cert.getDomain());
            } else {
                log.debug("Certificate for domain: {} is not expired yet", cert.getDomain());
            }
        });
    }

    private void renew(String domain) {
        Instant now = clock.instant();
        RenewalFailure previousFailure = failures.get(domain);
        if (previousFailure != null && now.isBefore(previousFailure.nextAttempt())) {
            log.info("Skipping renewal for domain: {} after {} failed attempt(s), next attempt not before {}",
                    domain, previousFailure.attempts(), previousFailure.nextAttempt());
            return;
        }

        log.info("Renewing certificate for domain: {}", domain);
        try {
            CertificateEntity renewed = certificateIssuer.issue(domain);
            failures.remove(domain);
            log.info("Renewed certificate for domain: {}, new expiry date {}", domain, renewed.getExpiryDate());
        } catch (Exception e) {
            int attempts = previousFailure == null ? 1 : previousFailure.attempts() + 1;
            RenewalFailure failure = new RenewalFailure(attempts, now.plus(backoff(attempts)));
            failures.put(domain, failure);
            log.error("Renewing certificate for domain: {} failed (attempt {}), keeping existing certificate, next attempt not before {}",
                    domain, attempts, failure.nextAttempt(), e);
        }
    }

    boolean isRenewalDue(CertificateEntity cert) {
        Instant renewalThreshold = cert.getExpiryDate().minus(renewalPropertiesConfig.daysBeforeExpiry(), ChronoUnit.DAYS);
        return clock.instant().isAfter(renewalThreshold);
    }

    static Duration backoff(int attempts) {
        int exponent = Math.min(Math.max(attempts - 1, 0), 20);
        Duration delay = INITIAL_BACKOFF.multipliedBy(1L << exponent);
        return delay.compareTo(MAX_BACKOFF) > 0 ? MAX_BACKOFF : delay;
    }

    private record RenewalFailure(int attempts, Instant nextAttempt) {
    }
}
