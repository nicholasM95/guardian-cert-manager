package be.nicholasmeyers.guardian.cert.manager.job;

import be.nicholasmeyers.guardian.cert.manager.service.RenewCertService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
public class RenewCertJob {

    private static final Logger log = LoggerFactory.getLogger(RenewCertJob.class);

    private final RenewCertService renewCertService;

    public RenewCertJob(RenewCertService renewCertService) {
        this.renewCertService = renewCertService;
    }

    @Scheduled(cron = "${renewal.cron}")
    public void renewCert() {
        log.debug("Renew cert");
        renewCertService.renewCert();
    }
}
