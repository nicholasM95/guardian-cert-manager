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
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Optional;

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

    private final CertificateIssuer issuer = new CertificateIssuer(challengeRepository, certificateRepository,
            certificateFileStore, account, Duration.ZERO, MAX_POLL_ATTEMPTS);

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
}
