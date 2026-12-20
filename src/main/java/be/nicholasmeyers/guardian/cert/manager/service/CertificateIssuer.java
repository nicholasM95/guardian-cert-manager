package be.nicholasmeyers.guardian.cert.manager.service;

import be.nicholasmeyers.guardian.cert.manager.exception.CertificateIssuanceException;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateEntity;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateRepository;
import be.nicholasmeyers.guardian.cert.manager.repository.ChallengeEntity;
import be.nicholasmeyers.guardian.cert.manager.repository.ChallengeRepository;
import org.shredzone.acme4j.Account;
import org.shredzone.acme4j.Authorization;
import org.shredzone.acme4j.Certificate;
import org.shredzone.acme4j.Order;
import org.shredzone.acme4j.Status;
import org.shredzone.acme4j.challenge.Http01Challenge;
import org.shredzone.acme4j.util.CSRBuilder;
import org.shredzone.acme4j.util.KeyPairUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Issues a certificate for a domain via ACME (HTTP-01), writes it to disk and registers it in the
 * {@link CertificateRepository}. Used both for the initial issuance at startup and for renewals.
 */
@Service
public class CertificateIssuer {

    static final Duration DEFAULT_POLL_INTERVAL = Duration.ofSeconds(3);
    static final int DEFAULT_MAX_POLL_ATTEMPTS = 100;

    private static final Logger log = LoggerFactory.getLogger(CertificateIssuer.class);

    private final ChallengeRepository challengeRepository;
    private final CertificateRepository certificateRepository;
    private final CertificateFileStore certificateFileStore;
    private final Account account;
    private final Duration pollInterval;
    private final int maxPollAttempts;
    private final Map<String, ReentrantLock> domainLocks = new ConcurrentHashMap<>();

    @Autowired
    public CertificateIssuer(ChallengeRepository challengeRepository, CertificateRepository certificateRepository,
                             CertificateFileStore certificateFileStore, Account account) {
        this(challengeRepository, certificateRepository, certificateFileStore, account, DEFAULT_POLL_INTERVAL, DEFAULT_MAX_POLL_ATTEMPTS);
    }

    CertificateIssuer(ChallengeRepository challengeRepository, CertificateRepository certificateRepository,
                      CertificateFileStore certificateFileStore, Account account, Duration pollInterval, int maxPollAttempts) {
        this.challengeRepository = challengeRepository;
        this.certificateRepository = certificateRepository;
        this.certificateFileStore = certificateFileStore;
        this.account = account;
        this.pollInterval = pollInterval;
        this.maxPollAttempts = maxPollAttempts;
    }

    /**
     * Requests a new certificate for the domain. On success the certificate is written to disk and saved in the
     * repository, replacing any existing entry. On failure a {@link CertificateIssuanceException} is thrown and the
     * existing certificate (files and repository entry) is left untouched.
     */
    public CertificateEntity issue(String domain) {
        ReentrantLock lock = domainLocks.computeIfAbsent(domain, d -> new ReentrantLock());
        lock.lock();
        try {
            return requestCertificate(domain);
        } catch (CertificateIssuanceException e) {
            throw e;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new CertificateIssuanceException("Interrupted while issuing certificate for domain " + domain, e);
        } catch (Exception e) {
            throw new CertificateIssuanceException("Failed to issue certificate for domain " + domain + ": " + e.getMessage(), e);
        } finally {
            lock.unlock();
        }
    }

    private CertificateEntity requestCertificate(String domain) throws Exception {
        log.info("Starting certificate request for domain: {}", domain);

        Order order = account.newOrder().domain(domain).create();

        for (Authorization auth : order.getAuthorizations()) {
            processAuthorization(domain, auth);
        }

        KeyPair domainKeyPair = KeyPairUtils.createKeyPair(2048);

        CSRBuilder csrBuilder = new CSRBuilder();
        csrBuilder.addDomain(domain);
        csrBuilder.sign(domainKeyPair);

        order.execute(csrBuilder.getEncoded());

        int attempts = 0;
        while (!isFinal(order.getStatus())) {
            if (attempts >= maxPollAttempts) {
                throw new CertificateIssuanceException("Timed out waiting for order of domain " + domain
                        + " after " + attempts + " attempts, last status " + order.getStatus());
            }
            attempts++;
            Thread.sleep(pollInterval.toMillis());
            log.info("Certificate request status: {}", order.getStatus());
            order.fetch();
        }

        log.info("Certificate request completed for domain: {} -- status {}", domain, order.getStatus());
        if (order.getStatus() != Status.VALID) {
            throw new CertificateIssuanceException("Order for domain " + domain + " ended with status " + order.getStatus());
        }

        Certificate certificate = order.getCertificate();
        List<X509Certificate> certificateChain = certificate.getCertificateChain();
        if (certificateChain == null || certificateChain.isEmpty()) {
            throw new CertificateIssuanceException("Empty certificate chain received for domain " + domain);
        }

        certificateFileStore.write(domain, certificateChain, domainKeyPair);

        X509Certificate leafCert = certificateChain.getFirst();
        CertificateEntity certificateEntity = new CertificateEntity(
                domain,
                leafCert,
                domainKeyPair,
                certificateChain,
                leafCert.getNotAfter().toInstant(),
                LocalDateTime.now()
        );
        certificateRepository.save(certificateEntity);

        log.info("Certificate issued for domain: {}, expires at {}", domain, certificateEntity.getExpiryDate());
        return certificateEntity;
    }

    private void processAuthorization(String domain, Authorization auth) throws Exception {
        log.info("Processing authorization for domain: {}", domain);

        Optional<Http01Challenge> challenge = auth.findChallenge(Http01Challenge.TYPE);
        if (challenge.isEmpty()) {
            throw new CertificateIssuanceException("No HTTP-01 challenge found for domain " + domain);
        }

        String token = challenge.get().getToken();
        String authorization = challenge.get().getAuthorization();

        challengeRepository.save(new ChallengeEntity(token, authorization));

        log.info("Challenge stored for domain {} with token: {}", domain, token);

        try {
            challenge.get().trigger();

            int attempts = 0;
            while (!isFinal(challenge.get().getStatus())) {
                if (attempts >= maxPollAttempts) {
                    throw new CertificateIssuanceException("Timed out waiting for challenge of domain " + domain
                            + " after " + attempts + " attempts, last status " + challenge.get().getStatus());
                }
                attempts++;
                Thread.sleep(pollInterval.toMillis());
                log.info("Challenge status: {}", challenge.get().getStatus());
                challenge.get().fetch();
            }
        } finally {
            challengeRepository.deleteByToken(token);
        }

        if (challenge.get().getStatus() != Status.VALID) {
            String error = challenge.get().getError().map(Object::toString).orElse("no error details provided");
            throw new CertificateIssuanceException("Challenge failed for domain " + domain + ": " + error);
        }

        log.info("Challenge completed successfully for domain: {}", domain);
    }

    private static boolean isFinal(Status status) {
        return status == Status.VALID || status == Status.INVALID;
    }
}
