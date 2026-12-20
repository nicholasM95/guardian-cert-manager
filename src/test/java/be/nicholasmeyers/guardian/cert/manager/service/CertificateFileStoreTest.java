package be.nicholasmeyers.guardian.cert.manager.service;

import be.nicholasmeyers.guardian.cert.manager.config.DirectoryPropertiesConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.shredzone.acme4j.util.KeyPairUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class CertificateFileStoreTest {

    private static final String DOMAIN = "example.com";

    @TempDir
    Path certificatesDir;

    @Test
    void write_whenNoFilesExist_thenCertificateChainAndKeyAreWritten() throws Exception {
        CertificateFileStore store = createStore();
        byte[] leaf = {1, 2, 3};
        byte[] issuer = {4, 5, 6};

        store.write(DOMAIN, List.of(certificate(leaf), certificate(issuer)), KeyPairUtils.createKeyPair(2048));

        Path domainDir = certificatesDir.resolve(DOMAIN);
        String certificateContent = Files.readString(domainDir.resolve(CertificateFileStore.CERTIFICATE_FILE));
        assertThat(certificateContent).isEqualTo(pem(leaf) + pem(issuer));
        assertThat(Files.readString(domainDir.resolve(CertificateFileStore.PRIVATE_KEY_FILE))).contains("PRIVATE KEY");
        assertNoTempFiles(domainDir);
    }

    @Test
    void write_whenFilesExist_thenFilesAreReplaced() throws Exception {
        Path domainDir = Files.createDirectories(certificatesDir.resolve(DOMAIN));
        Files.writeString(domainDir.resolve(CertificateFileStore.CERTIFICATE_FILE), "old certificate");
        Files.writeString(domainDir.resolve(CertificateFileStore.PRIVATE_KEY_FILE), "old key");
        byte[] leaf = {7, 8, 9};

        createStore().write(DOMAIN, List.of(certificate(leaf)), KeyPairUtils.createKeyPair(2048));

        assertThat(Files.readString(domainDir.resolve(CertificateFileStore.CERTIFICATE_FILE))).isEqualTo(pem(leaf));
        assertThat(Files.readString(domainDir.resolve(CertificateFileStore.PRIVATE_KEY_FILE))).doesNotContain("old key");
        assertNoTempFiles(domainDir);
    }

    @Test
    void write_whenWritingFails_thenExistingFilesAreUntouched() throws Exception {
        Path domainDir = Files.createDirectories(certificatesDir.resolve(DOMAIN));
        Files.writeString(domainDir.resolve(CertificateFileStore.CERTIFICATE_FILE), "old certificate");
        Files.writeString(domainDir.resolve(CertificateFileStore.PRIVATE_KEY_FILE), "old key");
        X509Certificate brokenCertificate = mock(X509Certificate.class);
        when(brokenCertificate.getEncoded()).thenThrow(new CertificateEncodingException("broken"));

        assertThatThrownBy(() -> createStore().write(DOMAIN, List.of(brokenCertificate), KeyPairUtils.createKeyPair(2048)))
                .isInstanceOf(CertificateEncodingException.class);

        assertThat(Files.readString(domainDir.resolve(CertificateFileStore.CERTIFICATE_FILE))).isEqualTo("old certificate");
        assertThat(Files.readString(domainDir.resolve(CertificateFileStore.PRIVATE_KEY_FILE))).isEqualTo("old key");
        assertNoTempFiles(domainDir);
    }

    private CertificateFileStore createStore() {
        return new CertificateFileStore(new DirectoryPropertiesConfig(certificatesDir.toString(), certificatesDir.resolve("account.key").toString()));
    }

    private static X509Certificate certificate(byte[] encoded) throws CertificateEncodingException {
        X509Certificate certificate = mock(X509Certificate.class);
        when(certificate.getEncoded()).thenReturn(encoded);
        return certificate;
    }

    private static String pem(byte[] encoded) {
        return "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(encoded)
                + "\n-----END CERTIFICATE-----\n";
    }

    private static void assertNoTempFiles(Path domainDir) throws Exception {
        try (Stream<Path> files = Files.list(domainDir)) {
            assertThat(files.map(path -> path.getFileName().toString())).noneMatch(name -> name.endsWith(".tmp"));
        }
    }
}
