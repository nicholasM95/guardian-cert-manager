package be.nicholasmeyers.guardian.cert.manager.service;

import be.nicholasmeyers.guardian.cert.manager.exception.CertificateIssuanceException;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateEntity;
import be.nicholasmeyers.guardian.cert.manager.repository.CertificateRepository;
import be.nicholasmeyers.guardian.cert.manager.repository.ChallengeEntity;
import be.nicholasmeyers.guardian.cert.manager.repository.ChallengeRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.shredzone.acme4j.Account;
import org.shredzone.acme4j.Authorization;
import org.shredzone.acme4j.Certificate;
import org.shredzone.acme4j.Order;
import org.shredzone.acme4j.OrderBuilder;
import org.shredzone.acme4j.Status;
import org.shredzone.acme4j.challenge.Http01Challenge;

import java.io.IOException;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class CertificateIssuerTest {

    private static final String DOMAIN = "example.com";
    private static final String TOKEN = "token";
    private static final String AUTHORIZATION = "token.authorization";
    private static final int MAX_POLL_ATTEMPTS = 2;

    private final ChallengeRepository challengeRepository = mock(ChallengeRepository.class);
    private final CertificateRepository certificateRepository = mock(CertificateRepository.class);
    private final CertificateFileStore certificateFileStore = mock(CertificateFileStore.class);
    private final Account account = mock(Account.class);
    private final OrderBuilder orderBuilder = mock(OrderBuilder.class);
    private final Order order = mock(Order.class);
    private final Authorization authorization = mock(Authorization.class);
    private final Http01Challenge challenge = mock(Http01Challenge.class);
    private final Certificate certificate = mock(Certificate.class);
    private final X509Certificate leafCertificate = mock(X509Certificate.class);

    private static final Duration POLL_INTERVAL = Duration.ofSeconds(3);
    private static final Duration POLL_TIMEOUT = Duration.ofSeconds(10);
    private static final Duration MAX_POLL_WAIT = Duration.ofSeconds(30);

    private final MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
    private final List<Duration> sleeps = new ArrayList<>();
    private final CertificateIssuer.Sleeper sleeper = duration -> {
        sleeps.add(duration);
        clock.advance(duration);
    };

    private final CertificateIssuer issuer = new CertificateIssuer(challengeRepository, certificateRepository,
            certificateFileStore, account, Duration.ZERO, MAX_POLL_ATTEMPTS, POLL_TIMEOUT, MAX_POLL_WAIT, clock, sleeper);

    private CertificateIssuer timedIssuer(Duration pollTimeout) {
        return new CertificateIssuer(challengeRepository, certificateRepository, certificateFileStore, account,
                POLL_INTERVAL, 100, pollTimeout, MAX_POLL_WAIT, clock, sleeper);
    }

    @BeforeEach
    void setUp() throws Exception {
        when(account.newOrder()).thenReturn(orderBuilder);
        when(orderBuilder.domain(DOMAIN)).thenReturn(orderBuilder);
        when(orderBuilder.create()).thenReturn(order);
        when(order.getAuthorizations()).thenReturn(List.of(authorization));
        when(authorization.<Http01Challenge>findChallenge(Http01Challenge.TYPE)).thenReturn(Optional.of(challenge));
        when(challenge.getToken()).thenReturn(TOKEN);
        when(challenge.getAuthorization()).thenReturn(AUTHORIZATION);
        when(challenge.getStatus()).thenReturn(Status.VALID);
        when(order.getStatus()).thenReturn(Status.VALID);
        when(order.getCertificate()).thenReturn(certificate);
        when(certificate.getCertificateChain()).thenReturn(List.of(leafCertificate));
    }

    @Test
    void issue_whenOrderIsValid_thenCertificateIsWrittenAndSavedInRepository() throws Exception {
        Instant notAfter = Instant.parse("2027-03-20T00:00:00Z");
        when(leafCertificate.getNotAfter()).thenReturn(Date.from(notAfter));

        CertificateEntity result = issuer.issue(DOMAIN);

        assertThat(result.getDomain()).isEqualTo(DOMAIN);
        assertThat(result.getExpiryDate()).isEqualTo(notAfter);
        verify(certificateFileStore).write(eq(DOMAIN), eq(List.of(leafCertificate)), any());
        ArgumentCaptor<CertificateEntity> saved = ArgumentCaptor.forClass(CertificateEntity.class);
        verify(certificateRepository).save(saved.capture());
        assertThat(saved.getValue()).isSameAs(result);
    }

    @Test
    void issue_storesChallengeAndRemovesItAfterwards() {
        when(leafCertificate.getNotAfter()).thenReturn(new Date());

        issuer.issue(DOMAIN);

        ArgumentCaptor<ChallengeEntity> stored = ArgumentCaptor.forClass(ChallengeEntity.class);
        verify(challengeRepository).save(stored.capture());
        assertThat(stored.getValue().getToken()).isEqualTo(TOKEN);
        assertThat(stored.getValue().getAuthorization()).isEqualTo(AUTHORIZATION);
        verify(challengeRepository).deleteByToken(TOKEN);
    }

    @Test
    void issue_whenChallengeIsInvalid_thenExceptionIsThrownAndNothingIsStored() throws Exception {
        when(challenge.getStatus()).thenReturn(Status.INVALID);

        assertThatThrownBy(() -> issuer.issue(DOMAIN))
                .isInstanceOf(CertificateIssuanceException.class)
                .hasMessageContaining("Challenge failed");

        verify(challengeRepository).deleteByToken(TOKEN);
        verify(certificateFileStore, never()).write(anyString(), anyList(), any());
        verify(certificateRepository, never()).save(any());
    }

    @Test
    void issue_whenOrderIsInvalid_thenExceptionIsThrownAndNothingIsStored() throws Exception {
        when(order.getStatus()).thenReturn(Status.INVALID);

        assertThatThrownBy(() -> issuer.issue(DOMAIN))
                .isInstanceOf(CertificateIssuanceException.class)
                .hasMessageContaining("INVALID");

        verify(certificateFileStore, never()).write(anyString(), anyList(), any());
        verify(certificateRepository, never()).save(any());
    }

    @Test
    void issue_whenChallengeNeverCompletes_thenPollingStopsAfterMaxAttempts() throws Exception {
        when(challenge.getStatus()).thenReturn(Status.PENDING);

        assertThatThrownBy(() -> issuer.issue(DOMAIN))
                .isInstanceOf(CertificateIssuanceException.class)
                .hasMessageContaining("Timed out");

        verify(challenge, times(MAX_POLL_ATTEMPTS)).fetch();
        verify(challengeRepository).deleteByToken(TOKEN);
        verify(certificateRepository, never()).save(any());
    }

    @Test
    void issue_whenOrderNeverCompletes_thenPollingStopsAfterMaxAttempts() throws Exception {
        when(order.getStatus()).thenReturn(Status.PROCESSING);

        assertThatThrownBy(() -> issuer.issue(DOMAIN))
                .isInstanceOf(CertificateIssuanceException.class)
                .hasMessageContaining("Timed out");

        verify(order, times(MAX_POLL_ATTEMPTS)).fetch();
        verify(certificateFileStore, never()).write(anyString(), anyList(), any());
        verify(certificateRepository, never()).save(any());
    }

    @Test
    void issue_whenWritingFilesFails_thenRepositoryIsNotUpdated() throws Exception {
        when(leafCertificate.getNotAfter()).thenReturn(new Date());
        doThrow(new IOException("disk full"))
                .when(certificateFileStore).write(eq(DOMAIN), anyList(), any());

        assertThatThrownBy(() -> issuer.issue(DOMAIN))
                .isInstanceOf(CertificateIssuanceException.class)
                .hasMessageContaining("disk full");

        verify(certificateRepository, never()).save(any());
    }

    @Test
    void issue_whenChallengeFetchReturnsRetryAfter_thenItIsUsedAsWait() throws Exception {
        when(leafCertificate.getNotAfter()).thenReturn(new Date());
        AtomicReference<Status> challengeStatus = new AtomicReference<>(Status.PENDING);
        when(challenge.getStatus()).thenAnswer(invocation -> challengeStatus.get());
        when(challenge.fetch())
                .thenAnswer(invocation -> Optional.of(clock.instant().plusSeconds(10)))
                .thenAnswer(invocation -> {
                    challengeStatus.set(Status.VALID);
                    return Optional.empty();
                });

        timedIssuer(Duration.ofMinutes(2)).issue(DOMAIN);

        assertThat(sleeps).containsExactly(POLL_INTERVAL, Duration.ofSeconds(10));
        verify(challengeRepository).deleteByToken(TOKEN);
    }

    @Test
    void issue_whenOrderFetchReturnsRetryAfter_thenItIsUsedAsWait() throws Exception {
        when(leafCertificate.getNotAfter()).thenReturn(new Date());
        AtomicReference<Status> orderStatus = new AtomicReference<>(Status.PROCESSING);
        when(order.getStatus()).thenAnswer(invocation -> orderStatus.get());
        when(order.fetch())
                .thenAnswer(invocation -> Optional.of(clock.instant().plusSeconds(7)))
                .thenAnswer(invocation -> {
                    orderStatus.set(Status.VALID);
                    return Optional.empty();
                });

        timedIssuer(Duration.ofMinutes(2)).issue(DOMAIN);

        assertThat(sleeps).containsExactly(POLL_INTERVAL, Duration.ofSeconds(7));
        verify(certificateRepository).save(any());
    }

    @Test
    void issue_whenRetryAfterIsKnownBeforeFirstPoll_thenItIsUsedForTheFirstWait() throws Exception {
        when(leafCertificate.getNotAfter()).thenReturn(new Date());
        AtomicReference<Status> challengeStatus = new AtomicReference<>(Status.PENDING);
        when(challenge.getStatus()).thenAnswer(invocation -> challengeStatus.get());
        when(challenge.getRetryAfter()).thenReturn(Optional.of(clock.instant().plusSeconds(5)));
        when(challenge.fetch()).thenAnswer(invocation -> {
            challengeStatus.set(Status.VALID);
            return Optional.empty();
        });

        timedIssuer(Duration.ofMinutes(2)).issue(DOMAIN);

        assertThat(sleeps).containsExactly(Duration.ofSeconds(5));
    }

    @Test
    void issue_whenFetchReturnsNoRetryAfter_thenDefaultIntervalIsUsed() throws Exception {
        when(leafCertificate.getNotAfter()).thenReturn(new Date());
        AtomicReference<Status> challengeStatus = new AtomicReference<>(Status.PENDING);
        when(challenge.getStatus()).thenAnswer(invocation -> challengeStatus.get());
        when(challenge.fetch())
                .thenReturn(Optional.empty())
                .thenAnswer(invocation -> {
                    challengeStatus.set(Status.VALID);
                    return Optional.empty();
                });

        timedIssuer(Duration.ofMinutes(2)).issue(DOMAIN);

        assertThat(sleeps).containsExactly(POLL_INTERVAL, POLL_INTERVAL);
    }

    @Test
    void issue_whenRetryAfterIsFarInTheFuture_thenWaitIsCappedByMaxWaitAndRemainingBudget() throws Exception {
        when(challenge.getStatus()).thenReturn(Status.PENDING);
        when(challenge.fetch()).thenAnswer(invocation -> Optional.of(clock.instant().plus(Duration.ofHours(1))));

        assertThatThrownBy(() -> timedIssuer(Duration.ofSeconds(45)).issue(DOMAIN))
                .isInstanceOf(CertificateIssuanceException.class)
                .hasMessageContaining("Timed out");

        assertThat(sleeps).containsExactly(POLL_INTERVAL, MAX_POLL_WAIT, Duration.ofSeconds(12));
        verify(challengeRepository).deleteByToken(TOKEN);
    }

    @Test
    void issue_whenChallengeExceedsTotalTimeout_thenTimedOutAndChallengeIsRemoved() throws Exception {
        when(challenge.getStatus()).thenReturn(Status.PENDING);

        assertThatThrownBy(() -> timedIssuer(POLL_TIMEOUT).issue(DOMAIN))
                .isInstanceOf(CertificateIssuanceException.class)
                .hasMessageContaining("Timed out")
                .hasMessageContaining("challenge")
                .hasMessageContaining(DOMAIN)
                .hasMessageContaining("PENDING");

        assertThat(sleeps).containsExactly(POLL_INTERVAL, POLL_INTERVAL, POLL_INTERVAL, Duration.ofSeconds(1));
        verify(challenge, times(4)).fetch();
        verify(challengeRepository).deleteByToken(TOKEN);
        verify(certificateRepository, never()).save(any());
    }

    @Test
    void issue_whenOrderExceedsTotalTimeout_thenTimedOutAndNothingIsStored() throws Exception {
        when(order.getStatus()).thenReturn(Status.PROCESSING);

        assertThatThrownBy(() -> timedIssuer(POLL_TIMEOUT).issue(DOMAIN))
                .isInstanceOf(CertificateIssuanceException.class)
                .hasMessageContaining("Timed out")
                .hasMessageContaining("order")
                .hasMessageContaining(DOMAIN)
                .hasMessageContaining("PROCESSING");

        assertThat(sleeps).containsExactly(POLL_INTERVAL, POLL_INTERVAL, POLL_INTERVAL, Duration.ofSeconds(1));
        verify(order, times(4)).fetch();
        verify(certificateFileStore, never()).write(anyString(), anyList(), any());
        verify(certificateRepository, never()).save(any());
    }

    @Test
    void issue_whenInterruptedWhilePolling_thenInterruptFlagIsRestoredAndExceptionIsWrapped() {
        when(challenge.getStatus()).thenReturn(Status.PENDING);
        CertificateIssuer interruptedIssuer = new CertificateIssuer(challengeRepository, certificateRepository,
                certificateFileStore, account, POLL_INTERVAL, 100, POLL_TIMEOUT, MAX_POLL_WAIT, clock,
                duration -> {
                    throw new InterruptedException("stop");
                });

        try {
            assertThatThrownBy(() -> interruptedIssuer.issue(DOMAIN))
                    .isInstanceOf(CertificateIssuanceException.class)
                    .hasMessageContaining("Interrupted")
                    .hasCauseInstanceOf(InterruptedException.class);
            assertThat(Thread.currentThread().isInterrupted()).isTrue();
            verify(challengeRepository).deleteByToken(TOKEN);
        } finally {
            Thread.interrupted();
        }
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
