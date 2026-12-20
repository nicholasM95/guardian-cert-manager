package be.nicholasmeyers.guardian.cert.manager.service;

import be.nicholasmeyers.guardian.cert.manager.config.RenewalPropertiesConfig;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateEntity;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateRepository;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class RenewCertServiceTest {

    private static final String CRON = "0 17 3,15 * * *";

    private final CertificateRepository certificateRepository = mock(CertificateRepository.class);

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

    private RenewCertService createService(int daysBeforeExpiry) {
        return new RenewCertService(certificateRepository, new RenewalPropertiesConfig(CRON, daysBeforeExpiry));
    }

    private static CertificateEntity certificateExpiringInDays(int days) {
        Instant expiryDate = Instant.now().plus(days, ChronoUnit.DAYS);
        return new CertificateEntity("example.com", null, null, List.of(), expiryDate, LocalDateTime.now());
    }
}
