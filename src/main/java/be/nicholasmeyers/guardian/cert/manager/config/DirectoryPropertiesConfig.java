package be.nicholasmeyers.guardian.cert.manager.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "directory")
public record DirectoryPropertiesConfig(String certificatesPath, String accountKeyPath) {
}
