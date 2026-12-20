package be.nicholasmeyers.guardian.cert.manager.repository;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class CertificateMapRepositoryTest {

    private static final String DOMAIN = "example.com";

    private final CertificateMapRepository repository = new CertificateMapRepository();

    @Test
    void save_whenCertificateExistsForDomain_thenItIsReplaced() {
        CertificateEntity old = certificate(DOMAIN, 10);
        CertificateEntity renewed = certificate(DOMAIN, 90);

        repository.save(old);
        repository.save(renewed);

        assertThat(repository.findByDomain(DOMAIN)).contains(renewed);
        assertThat(repository.findAll()).containsExactly(renewed);
    }

    @Test
    void findByDomain_whenNoCertificateExists_thenEmpty() {
        assertThat(repository.findByDomain(DOMAIN)).isEmpty();
    }

    @Test
    void findAll_returnsSnapshotThatIsNotAffectedByLaterSaves() {
        repository.save(certificate(DOMAIN, 10));

        List<CertificateEntity> snapshot = repository.findAll();
        repository.save(certificate("other.example.com", 10));

        assertThat(snapshot).hasSize(1);
        assertThat(repository.findAll()).hasSize(2);
    }

    private static CertificateEntity certificate(String domain, int daysUntilExpiry) {
        return new CertificateEntity(domain, null, null, List.of(), Instant.now().plus(daysUntilExpiry, ChronoUnit.DAYS), LocalDateTime.now());
    }
}
