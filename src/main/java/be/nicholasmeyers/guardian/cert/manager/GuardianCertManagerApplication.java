package be.nicholasmeyers.guardian.cert.manager;

import be.nicholasmeyers.guardian.cert.manager.config.AcmePropertiesConfig;
import be.nicholasmeyers.guardian.cert.manager.config.ApplicationProperties;
import be.nicholasmeyers.guardian.cert.manager.config.DirectoryPropertiesConfig;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
@EnableConfigurationProperties({DirectoryPropertiesConfig.class, AcmePropertiesConfig.class, ApplicationProperties.class})
public class GuardianCertManagerApplication {

    static void main(String[] args) {
        SpringApplication.run(GuardianCertManagerApplication.class, args);
    }

}
