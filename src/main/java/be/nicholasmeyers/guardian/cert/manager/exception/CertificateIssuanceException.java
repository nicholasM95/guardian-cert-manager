package be.nicholasmeyers.guardian.cert.manager.exception;

public class CertificateIssuanceException extends RuntimeException {
    public CertificateIssuanceException(String message) {
        super(message);
    }

    public CertificateIssuanceException(String message, Throwable cause) {
        super(message, cause);
    }
}
