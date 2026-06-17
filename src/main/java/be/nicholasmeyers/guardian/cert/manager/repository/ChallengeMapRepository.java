package be.nicholasmeyers.guardian.cert.manager.repository;

import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

@Component
public class ChallengeMapRepository implements ChallengeRepository {

    private final Map<String, String> challengeMap = new HashMap<>();

    @Override
    public void save(ChallengeEntity challengeEntity) {
        if (challengeMap.containsKey(challengeEntity.getToken())) {
            throw new RuntimeException("Challenge already exists");
        }
        challengeMap.put(challengeEntity.getToken(), challengeEntity.getAuthorization());
    }

    @Override
    public void deleteByToken(String token) {
        if (challengeMap.containsKey(token)) {
            challengeMap.remove(token);
        }
    }

    @Override
    public Optional<String> getAuthorizationByToken(String token) {
        if (challengeMap.containsKey(token)) {
            return Optional.of(challengeMap.get(token));
        }
        return Optional.empty();
    }
}
