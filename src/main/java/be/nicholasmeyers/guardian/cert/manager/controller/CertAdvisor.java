package be.nicholasmeyers.guardian.cert.manager.controller;

import be.nicholasmeyers.guardian.cert.manager.exception.AuthorizationNotFoundException;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;

@ControllerAdvice
public class CertAdvisor {

    private static final Logger log = LoggerFactory.getLogger(CertAdvisor.class);

    @ExceptionHandler({AuthorizationNotFoundException.class})
    protected ResponseEntity<ProblemDetailResponseResource> handleAuthorizationNotFoundException(AuthorizationNotFoundException exception, HttpServletRequest request) {
        ProblemDetailResponseResource problemDetail =
                new ProblemDetailResponseResource("Something went wrong with the find Authorization", 400, exception.getMessage(), request.getRequestURI());
        log.warn(problemDetail.getDetail());
        return ResponseEntity.status(problemDetail.getStatus()).body(problemDetail);
    }
}
