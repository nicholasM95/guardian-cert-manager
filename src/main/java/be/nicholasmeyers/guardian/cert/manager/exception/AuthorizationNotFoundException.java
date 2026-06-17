package be.nicholasmeyers.guardian.cert.manager.exception;

public class AuthorizationNotFoundException extends RuntimeException {
    public AuthorizationNotFoundException(String message) {
        super(message);
    }
}
