package be.nicholasmeyers.guardian.cert.manager.service;

import be.nicholasmeyers.guardian.cert.manager.config.DirectoryPropertiesConfig;
import org.shredzone.acme4j.util.KeyPairUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.KeyPair;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;

@Component
public class CertificateFileStore {

    static final String CERTIFICATE_FILE = "certificate.crt";
    static final String PRIVATE_KEY_FILE = "private.key";
    private static final String TEMP_SUFFIX = ".tmp";

    private static final Logger log = LoggerFactory.getLogger(CertificateFileStore.class);

    private final DirectoryPropertiesConfig directoryPropertiesConfig;

    public CertificateFileStore(DirectoryPropertiesConfig directoryPropertiesConfig) {
        this.directoryPropertiesConfig = directoryPropertiesConfig;
    }

    /**
     * Writes the certificate chain and key pair for a domain. Both files are first written to a temp file in the
     * domain directory and then atomically moved over the existing files, so readers never see a truncated file.
     * If writing fails, the existing files are left untouched.
     */
    public void write(String domain, List<X509Certificate> certificateChain, KeyPair keyPair) throws IOException, CertificateEncodingException {
        Path domainDir = Paths.get(directoryPropertiesConfig.certificatesPath(), domain);
        Files.createDirectories(domainDir);

        Path certPath = domainDir.resolve(CERTIFICATE_FILE);
        Path keyPath = domainDir.resolve(PRIVATE_KEY_FILE);
        Path certTempPath = domainDir.resolve(CERTIFICATE_FILE + TEMP_SUFFIX);
        Path keyTempPath = domainDir.resolve(PRIVATE_KEY_FILE + TEMP_SUFFIX);

        try {
            try (Writer writer = Files.newBufferedWriter(certTempPath, StandardCharsets.US_ASCII)) {
                for (X509Certificate certificate : certificateChain) {
                    writeCertificatePem(certificate, writer);
                }
            }

            try (Writer writer = Files.newBufferedWriter(keyTempPath, StandardCharsets.US_ASCII)) {
                KeyPairUtils.writeKeyPair(keyPair, writer);
            }

            // Two files cannot be swapped together atomically; the key is moved first and the certificate last,
            // so the window in which the pair does not match is as short as possible.
            Files.move(keyTempPath, keyPath, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            Files.move(certTempPath, certPath, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(certTempPath);
            Files.deleteIfExists(keyTempPath);
        }

        log.info("Certificate and key saved for domain: {}", domain);
    }

    private void writeCertificatePem(X509Certificate certificate, Writer writer) throws IOException, CertificateEncodingException {
        writer.write("-----BEGIN CERTIFICATE-----\n");
        writer.write(Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(certificate.getEncoded()));
        writer.write("\n-----END CERTIFICATE-----\n");
    }
}
