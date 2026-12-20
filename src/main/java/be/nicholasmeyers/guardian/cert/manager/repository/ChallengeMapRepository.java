package be.nicholasmeyers.guardian.cert.manager.repository;

import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class ChallengeMapRepository implements ChallengeRepository {

    private final Map<String, String> challengeMap = new ConcurrentHashMap<>();

    @Override
    public void save(ChallengeEntity challengeEntity) {
        if (challengeMap.putIfAbsent(challengeEntity.getToken(), challengeEntity.getAuthorization()) != null) {
            throw new RuntimeException("Challenge already exists");
        }
    }

    @Override
    public void deleteByToken(String token) {
        challengeMap.remove(token);
    }

    @Override
    public Optional<String> getAuthorizationByToken(String token) {
        return Optional.ofNullable(challengeMap.get(token));
    }
}
