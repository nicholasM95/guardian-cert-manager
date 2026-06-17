package be.nicholasmeyers.guardian.cert.manager.event.listener;

import be.nicholasmeyers.guardian.cert.manager.event.LoadExistingCertificatesDoneEvent;
import be.nicholasmeyers.guardian.cert.manager.service.CreateNewCertificateService;
import be.nicholasmeyers.guardian.cert.manager.service.LoadExistingCertificatesService;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

@Component
public class ApplicationEventListener {

    private final LoadExistingCertificatesService loadExistingCertificatesService;
    private final CreateNewCertificateService createNewCertificateService;

    public ApplicationEventListener(LoadExistingCertificatesService loadExistingCertificatesService, CreateNewCertificateService createNewCertificateService) {
        this.loadExistingCertificatesService = loadExistingCertificatesService;
        this.createNewCertificateService = createNewCertificateService;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void initialize() {
        loadExistingCertificatesService.loadExistingCertificates();
    }

    @EventListener
    public void handleLoadExistingCertificatesDoneEvent(LoadExistingCertificatesDoneEvent event) {
        createNewCertificateService.createNewCertificate();
    }
}
