package be.nicholasmeyers.guardian.cert.manager.config;

import org.shredzone.acme4j.Account;
import org.shredzone.acme4j.AccountBuilder;
import org.shredzone.acme4j.Session;
import org.shredzone.acme4j.util.KeyPairUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.io.FileReader;
import java.io.FileWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;

@Configuration
public class CertClientConfig {

    private static final Logger log = LoggerFactory.getLogger(CertClientConfig.class);
    private final DirectoryPropertiesConfig directoryPropertiesConfig;
    private final AcmePropertiesConfig acmePropertiesConfig;

    public CertClientConfig(DirectoryPropertiesConfig directoryPropertiesConfig, AcmePropertiesConfig acmePropertiesConfig) {
        this.directoryPropertiesConfig = directoryPropertiesConfig;
        this.acmePropertiesConfig = acmePropertiesConfig;
    }

    @Bean
    public Session session() {
        String acmeUrl = acmePropertiesConfig.stagingEnabled() ?
                "acme://letsencrypt.org/staging" :
                "acme://letsencrypt.org";

        return new Session(acmeUrl);
    }

    @Bean
    public Account account(Session session) throws Exception {
        KeyPair accountKeyPair = loadOrCreateAccountKeyPair();
        String acmeEmail = acmePropertiesConfig.email();

        AccountBuilder accountBuilder = new AccountBuilder()
                .agreeToTermsOfService()
                .useKeyPair(accountKeyPair);

        if (acmeEmail != null && !acmeEmail.isEmpty()) {
            accountBuilder.addContact("mailto:" + acmeEmail);
        }

        return accountBuilder.create(session);
    }

    private KeyPair loadOrCreateAccountKeyPair() throws Exception {
        Files.createDirectories(Paths.get(directoryPropertiesConfig.certificatesPath()));
        Files.createDirectories(Paths.get(directoryPropertiesConfig.accountKeyPath()).getParent());
        Path keyPath = Paths.get(directoryPropertiesConfig.accountKeyPath());

        if (Files.exists(keyPath)) {
            log.info("Loading existing account key pair");
            try (FileReader fr = new FileReader(keyPath.toFile())) {
                return KeyPairUtils.readKeyPair(fr);
            }
        } else {
            log.info("Creating new account key pair");
            KeyPair keyPair = KeyPairUtils.createKeyPair(2048);

            try (FileWriter fw = new FileWriter(keyPath.toFile())) {
                KeyPairUtils.writeKeyPair(keyPair, fw);
            }

            return keyPair;
        }
    }
}
