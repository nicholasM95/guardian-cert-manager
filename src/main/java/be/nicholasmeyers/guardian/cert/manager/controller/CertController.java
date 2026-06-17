package be.nicholasmeyers.guardian.cert.manager.controller;

import be.nicholasmeyers.guardian.cert.manager.service.GetChallengeService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/.well-known/acme-challenge")
public class CertController {


    private static final Logger log = LoggerFactory.getLogger(CertController.class);
    private final GetChallengeService getChallengeService;

    public CertController(GetChallengeService getChallengeService) {
        this.getChallengeService = getChallengeService;
    }

    @RequestMapping("/{token}")
    public String getChallenge(@PathVariable String token) {
        log.info("Received challenge for token {}", token);
        return getChallengeService.getAuthorizationByToken(token);
    }

}
