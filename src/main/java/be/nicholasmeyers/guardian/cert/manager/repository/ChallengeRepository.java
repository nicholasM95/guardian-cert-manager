package be.nicholasmeyers.guardian.cert.manager.repository;

import java.util.Optional;

public interface ChallengeRepository {
    void save(ChallengeEntity challengeEntity);

    void deleteByToken(String token);

    Optional<String> getAuthorizationByToken(String token);
}
