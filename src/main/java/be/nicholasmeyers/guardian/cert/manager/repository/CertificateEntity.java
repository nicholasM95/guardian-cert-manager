package be.nicholasmeyers.guardian.cert.manager.repository;

import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.List;

public class CertificateEntity {

    private final String domain;
    private final X509Certificate certificate;
    private final KeyPair keyPair;
    private final List<X509Certificate> certificateChain;
    private final Instant expiryDate;
    private final LocalDateTime lastLoaded;

    public CertificateEntity(String domain, X509Certificate certificate, KeyPair keyPair, List<X509Certificate> certificateChain, Instant expiryDate, LocalDateTime lastLoaded) {
        this.domain = domain;
        this.certificate = certificate;
        this.keyPair = keyPair;
        this.certificateChain = certificateChain;
        this.expiryDate = expiryDate;
        this.lastLoaded = lastLoaded;
    }

    public String getDomain() {
        return domain;
    }

    public Instant getExpiryDate() {
        return expiryDate;
    }
}
