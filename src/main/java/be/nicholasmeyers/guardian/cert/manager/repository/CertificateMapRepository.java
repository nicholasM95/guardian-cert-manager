package be.nicholasmeyers.guardian.cert.manager.repository;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class CertificateMapRepository implements CertificateRepository {

    private static final Logger log = LoggerFactory.getLogger(CertificateMapRepository.class);
    private final Map<String, CertificateEntity> certificateMap = new ConcurrentHashMap<>();

    @Override
    public void save(CertificateEntity certificateEntity) {
        CertificateEntity previous = certificateMap.put(certificateEntity.getDomain(), certificateEntity);
        if (previous != null) {
            log.info("Replaced certificate for domain: {}", certificateEntity.getDomain());
        }
    }

    @Override
    public Optional<CertificateEntity> findByDomain(String domain) {
        return Optional.ofNullable(certificateMap.get(domain));
    }

    @Override
    public List<CertificateEntity> findAll() {
        return List.copyOf(certificateMap.values());
    }
}
