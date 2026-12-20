package be.nicholasmeyers.guardian.cert.manager.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "renewal")
public record RenewalPropertiesConfig(String cron, int daysBeforeExpiry) {
}
