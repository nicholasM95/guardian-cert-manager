package be.nicholasmeyers.guardian.cert.manager.repository;

public class ChallengeEntity {

    private final String token;
    private final String authorization;

    public ChallengeEntity(String token, String authorization) {
        this.token = token;
        this.authorization = authorization;
    }

    public String getToken() {
        return token;
    }

    public String getAuthorization() {
        return authorization;
    }
}
