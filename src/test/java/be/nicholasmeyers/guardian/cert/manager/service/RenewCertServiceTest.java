package be.nicholasmeyers.guardian.cert.manager.service;

import be.nicholasmeyers.guardian.cert.manager.config.RenewalPropertiesConfig;
import be.nicholasmeyers.guardian.cert.manager.exception.CertificateIssuanceException;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateEntity;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateMapRepository;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateRepository;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class RenewCertServiceTest {

    private static final String CRON = "0 17 3,15 * * *";
    private static final String DOMAIN = "example.com";
    private static final String OTHER_DOMAIN = "other.example.com";

    private final CertificateRepository certificateRepository = mock(CertificateRepository.class);
    private final CertificateIssuer certificateIssuer = mock(CertificateIssuer.class);
    private final MutableClock clock = new MutableClock(Instant.parse("2026-12-20T03:17:00Z"));

    @Test
    void isRenewalDue_whenCertificateExpiresInsideThreshold_thenRenewalIsDue() {
        RenewCertService service = createService(14);
        CertificateEntity cert = certificateExpiringInDays(13);

        assertThat(service.isRenewalDue(cert)).isTrue();
    }

    @Test
    void isRenewalDue_whenCertificateIsAlreadyExpired_thenRenewalIsDue() {
        RenewCertService service = createService(14);
        CertificateEntity cert = certificateExpiringInDays(-1);

        assertThat(service.isRenewalDue(cert)).isTrue();
    }

    @Test
    void isRenewalDue_whenCertificateExpiresOutsideThreshold_thenRenewalIsNotDue() {
        RenewCertService service = createService(14);
        CertificateEntity cert = certificateExpiringInDays(15);

        assertThat(service.isRenewalDue(cert)).isFalse();
    }

    @Test
    void isRenewalDue_whenCustomThresholdIsConfigured_thenCustomThresholdIsRespected() {
        CertificateEntity cert = certificateExpiringInDays(20);

        assertThat(createService(14).isRenewalDue(cert)).isFalse();
        assertThat(createService(30).isRenewalDue(cert)).isTrue();
    }

    @Test
    void renewCert_checksAllCertificatesFromRepository() {
        when(certificateRepository.findAll()).thenReturn(List.of(certificateExpiringInDays(1), certificateExpiringInDays(60)));
        RenewCertService service = createService(14);

        service.renewCert();

        verify(certificateRepository).findAll();
    }

    @Test
    void renewCert_whenCertificateIsDue_thenIssuerIsCalled() {
        when(certificateRepository.findAll()).thenReturn(List.of(certificate(DOMAIN, 13)));
        when(certificateIssuer.issue(DOMAIN)).thenReturn(certificate(DOMAIN, 90));

        createService(14).renewCert();

        verify(certificateIssuer).issue(DOMAIN);
    }

    @Test
    void renewCert_whenCertificateIsNotDue_thenIssuerIsNotCalled() {
        when(certificateRepository.findAll()).thenReturn(List.of(certificate(DOMAIN, 15)));

        createService(14).renewCert();

        verify(certificateIssuer, never()).issue(any());
    }

    @Test
    void renewCert_onlyRenewsCertificatesThatAreDue() {
        when(certificateRepository.findAll()).thenReturn(List.of(certificate(DOMAIN, 1), certificate(OTHER_DOMAIN, 60)));
        when(certificateIssuer.issue(DOMAIN)).thenReturn(certificate(DOMAIN, 90));

        createService(14).renewCert();

        verify(certificateIssuer).issue(DOMAIN);
        verify(certificateIssuer, never()).issue(OTHER_DOMAIN);
    }

    @Test
    void renewCert_whenRenewalSucceeds_thenRepositoryHoldsNewExpiryAndNextRunDoesNotRenewAgain() {
        CertificateRepository repository = new CertificateMapRepository();
        repository.save(certificate(DOMAIN, 10));
        CertificateEntity renewed = certificate(DOMAIN, 90);
        when(certificateIssuer.issue(DOMAIN)).thenAnswer(invocation -> {
            repository.save(renewed);
            return renewed;
        });
        RenewCertService service = new RenewCertService(repository, new RenewalPropertiesConfig(CRON, 14), certificateIssuer, clock);

        service.renewCert();
        service.renewCert();

        assertThat(repository.findByDomain(DOMAIN)).contains(renewed);
        verify(certificateIssuer, times(1)).issue(DOMAIN);
    }

    @Test
    void renewCert_whenRenewalFails_thenExistingCertificateIsKept() {
        CertificateRepository repository = new CertificateMapRepository();
        CertificateEntity existing = certificate(DOMAIN, 10);
        repository.save(existing);
        when(certificateIssuer.issue(DOMAIN)).thenThrow(new CertificateIssuanceException("boom"));
        RenewCertService service = new RenewCertService(repository, new RenewalPropertiesConfig(CRON, 14), certificateIssuer, clock);

        service.renewCert();

        assertThat(repository.findByDomain(DOMAIN)).contains(existing);
        assertThat(repository.findAll()).containsExactly(existing);
    }

    @Test
    void renewCert_whenRenewalFails_thenNothingIsSavedInRepository() {
        when(certificateRepository.findAll()).thenReturn(List.of(certificate(DOMAIN, 10)));
        when(certificateIssuer.issue(DOMAIN)).thenThrow(new CertificateIssuanceException("boom"));

        createService(14).renewCert();

        verify(certificateRepository, never()).save(any());
    }

    @Test
    void renewCert_whenRenewalFailsForOneDomain_thenOtherDomainsAreStillRenewed() {
        when(certificateRepository.findAll()).thenReturn(List.of(certificate(DOMAIN, 1), certificate(OTHER_DOMAIN, 1)));
        when(certificateIssuer.issue(DOMAIN)).thenThrow(new CertificateIssuanceException("boom"));
        when(certificateIssuer.issue(OTHER_DOMAIN)).thenReturn(certificate(OTHER_DOMAIN, 90));

        createService(14).renewCert();

        verify(certificateIssuer).issue(DOMAIN);
        verify(certificateIssuer).issue(OTHER_DOMAIN);
    }

    @Test
    void renewCert_whenRenewalFailed_thenRetryIsDelayedWithExponentialBackoff() {
        when(certificateRepository.findAll()).thenReturn(List.of(certificate(DOMAIN, 1)));
        when(certificateIssuer.issue(DOMAIN)).thenThrow(new CertificateIssuanceException("boom"));
        RenewCertService service = createService(14);

        service.renewCert();
        verify(certificateIssuer, times(1)).issue(DOMAIN);

        // within the first backoff window (1 hour): no new attempt
        clock.advance(Duration.ofMinutes(59));
        service.renewCert();
        verify(certificateIssuer, times(1)).issue(DOMAIN);

        // after the first backoff window: retried, fails again
        clock.advance(Duration.ofMinutes(2));
        service.renewCert();
        verify(certificateIssuer, times(2)).issue(DOMAIN);

        // second backoff window is 2 hours
        clock.advance(Duration.ofMinutes(119));
        service.renewCert();
        verify(certificateIssuer, times(2)).issue(DOMAIN);

        clock.advance(Duration.ofMinutes(2));
        service.renewCert();
        verify(certificateIssuer, times(3)).issue(DOMAIN);
    }

    @Test
    void renewCert_whenRenewalSucceedsAfterFailure_thenBackoffIsReset() {
        when(certificateRepository.findAll()).thenReturn(List.of(certificate(DOMAIN, 1)));
        when(certificateIssuer.issue(DOMAIN))
                .thenThrow(new CertificateIssuanceException("boom"))
                .thenReturn(certificate(DOMAIN, 90))
                .thenThrow(new CertificateIssuanceException("boom"));
        RenewCertService service = createService(14);

        service.renewCert();
        clock.advance(Duration.ofMinutes(61));
        service.renewCert();
        verify(certificateIssuer, times(2)).issue(DOMAIN);

        // success reset the failure state: the next run is not blocked by a backoff
        service.renewCert();
        verify(certificateIssuer, times(3)).issue(DOMAIN);
    }

    @Test
    void backoff_doublesPerAttemptAndIsCapped() {
        assertThat(RenewCertService.backoff(1)).isEqualTo(Duration.ofHours(1));
        assertThat(RenewCertService.backoff(2)).isEqualTo(Duration.ofHours(2));
        assertThat(RenewCertService.backoff(3)).isEqualTo(Duration.ofHours(4));
        assertThat(RenewCertService.backoff(5)).isEqualTo(Duration.ofHours(16));
        assertThat(RenewCertService.backoff(6)).isEqualTo(Duration.ofHours(24));
        assertThat(RenewCertService.backoff(1000)).isEqualTo(Duration.ofHours(24));
    }

    private RenewCertService createService(int daysBeforeExpiry) {
        return new RenewCertService(certificateRepository, new RenewalPropertiesConfig(CRON, daysBeforeExpiry), certificateIssuer, clock);
    }

    private CertificateEntity certificateExpiringInDays(int days) {
        return certificate(DOMAIN, days);
    }

    private CertificateEntity certificate(String domain, int daysUntilExpiry) {
        Instant expiryDate = clock.instant().plus(daysUntilExpiry, ChronoUnit.DAYS);
        return new CertificateEntity(domain, null, null, List.of(), expiryDate, LocalDateTime.now());
    }

    private static final class MutableClock extends Clock {

        private Instant instant;

        private MutableClock(Instant instant) {
            this.instant = instant;
        }

        void advance(Duration duration) {
            instant = instant.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return instant;
        }
    }
}
