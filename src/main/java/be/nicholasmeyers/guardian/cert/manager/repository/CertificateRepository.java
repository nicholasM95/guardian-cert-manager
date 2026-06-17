package be.nicholasmeyers.guardian.cert.manager.repository;

import java.util.List;
import java.util.Optional;

public interface CertificateRepository {

    void save(CertificateEntity certificateEntity);

    Optional<CertificateEntity> findByDomain(String domain);

    List<CertificateEntity> findAll();
}
