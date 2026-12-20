package be.nicholasmeyers.guardian.cert.manager.service;

import be.nicholasmeyers.guardian.cert.manager.exception.CertificateIssuanceException;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateEntity;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateRepository;
import be.nicholasmeyers.guardian.cert.manager.repository.ChallengeEntity;
import be.nicholasmeyers.guardian.cert.manager.repository.ChallengeRepository;
import org.shredzone.acme4j.Account;
import org.shredzone.acme4j.AcmeJsonResource;
import org.shredzone.acme4j.Authorization;
import org.shredzone.acme4j.Certificate;
import org.shredzone.acme4j.Order;
import org.shredzone.acme4j.Status;
import org.shredzone.acme4j.challenge.Http01Challenge;
import org.shredzone.acme4j.exception.AcmeException;
import org.shredzone.acme4j.util.CSRBuilder;
import org.shredzone.acme4j.util.KeyPairUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * Issues a certificate for a domain via ACME (HTTP-01), writes it to disk and registers it in the
 * {@link CertificateRepository}. Used both for the initial issuance at startup and for renewals.
 */
@Service
public class CertificateIssuer {

    /** Wait between two polls when the ACME server does not send a {@code Retry-After}. */
    static final Duration DEFAULT_POLL_INTERVAL = Duration.ofSeconds(3);
    /** Total time budget per polling loop (challenge or order). */
    static final Duration DEFAULT_POLL_TIMEOUT = Duration.ofMinutes(2);
    /** Upper bound for a single wait, whatever {@code Retry-After} the ACME server sends. */
    static final Duration DEFAULT_MAX_POLL_WAIT = Duration.ofSeconds(30);
    /** Secondary safety net next to the time budget, e.g. when the server keeps sending a past {@code Retry-After}. */
    static final int DEFAULT_MAX_POLL_ATTEMPTS = 100;

    private static final Logger log = LoggerFactory.getLogger(CertificateIssuer.class);

    private final ChallengeRepository challengeRepository;
    private final CertificateRepository certificateRepository;
    private final CertificateFileStore certificateFileStore;
    private final Account account;
    private final Duration pollInterval;
    private final int maxPollAttempts;
    private final Duration pollTimeout;
    private final Duration maxPollWait;
    private final Clock clock;
    private final Sleeper sleeper;
    private final Map<String, ReentrantLock> domainLocks = new ConcurrentHashMap<>();

    /**
     * Waits for the given duration. Abstracted so tests can verify the waits without really sleeping.
     */
    @FunctionalInterface
    interface Sleeper {
        void sleep(Duration duration) throws InterruptedException;
    }

    @Autowired
    public CertificateIssuer(ChallengeRepository challengeRepository, CertificateRepository certificateRepository,
                             CertificateFileStore certificateFileStore, Account account) {
        this(challengeRepository, certificateRepository, certificateFileStore, account, DEFAULT_POLL_INTERVAL,
                DEFAULT_MAX_POLL_ATTEMPTS, DEFAULT_POLL_TIMEOUT, DEFAULT_MAX_POLL_WAIT, Clock.systemUTC(), Thread::sleep);
    }

    CertificateIssuer(ChallengeRepository challengeRepository, CertificateRepository certificateRepository,
                      CertificateFileStore certificateFileStore, Account account, Duration pollInterval,
                      int maxPollAttempts, Duration pollTimeout, Duration maxPollWait, Clock clock, Sleeper sleeper) {
        this.challengeRepository = challengeRepository;
        this.certificateRepository = certificateRepository;
        this.certificateFileStore = certificateFileStore;
        this.account = account;
        this.pollInterval = pollInterval;
        this.maxPollAttempts = maxPollAttempts;
        this.pollTimeout = pollTimeout;
        this.maxPollWait = maxPollWait;
        this.clock = clock;
        this.sleeper = sleeper;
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

        awaitFinalStatus("order", domain, order, order::getStatus);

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

            awaitFinalStatus("challenge", domain, challenge.get(), challenge.get()::getStatus);
        } finally {
            challengeRepository.deleteByToken(token);
        }

        if (challenge.get().getStatus() != Status.VALID) {
            String error = challenge.get().getError().map(Object::toString).orElse("no error details provided");
            throw new CertificateIssuanceException("Challenge failed for domain " + domain + ": " + error);
        }

        log.info("Challenge completed successfully for domain: {}", domain);
    }

    /**
     * Polls the resource until its status is VALID or INVALID. Between two polls it waits until the
     * {@code Retry-After} instant sent by the ACME server, or {@link #pollInterval} when there is none. A single wait
     * never exceeds {@link #maxPollWait} nor the remaining time budget. Throws a "Timed out" exception once the
     * {@link #pollTimeout} budget or {@link #maxPollAttempts} is exhausted.
     */
    private void awaitFinalStatus(String resourceName, String domain, AcmeJsonResource resource,
                                  Supplier<Status> status) throws AcmeException, InterruptedException {
        Instant start = clock.instant();
        Instant deadline = start.plus(pollTimeout);
        Optional<Instant> retryAfter = resource.getRetryAfter();
        int attempts = 0;
        while (!isFinal(status.get())) {
            Instant now = clock.instant();
            if (attempts >= maxPollAttempts || !now.isBefore(deadline)) {
                throw new CertificateIssuanceException("Timed out waiting for " + resourceName + " of domain " + domain
                        + " after " + attempts + " attempts (" + Duration.between(start, now).toSeconds()
                        + "s), last status " + status.get());
            }
            attempts++;
            sleeper.sleep(nextWait(retryAfter, now, deadline));
            log.info("Status of {} for domain {}: {}", resourceName, domain, status.get());
            retryAfter = resource.fetch();
        }
    }

    private Duration nextWait(Optional<Instant> retryAfter, Instant now, Instant deadline) {
        Duration wait = retryAfter
                .map(instant -> Duration.between(now, instant))
                .map(duration -> duration.isNegative() ? Duration.ZERO : duration)
                .map(duration -> min(duration, maxPollWait))
                .orElse(pollInterval);
        return min(wait, Duration.between(now, deadline));
    }

    private static Duration min(Duration a, Duration b) {
        return a.compareTo(b) <= 0 ? a : b;
    }

    private static boolean isFinal(Status status) {
        return status == Status.VALID || status == Status.INVALID;
    }
}
