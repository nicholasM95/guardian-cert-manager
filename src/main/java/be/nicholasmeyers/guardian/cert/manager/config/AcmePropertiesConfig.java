package be.nicholasmeyers.guardian.cert.manager.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "acme")
public record AcmePropertiesConfig(boolean stagingEnabled, String email) {
}
