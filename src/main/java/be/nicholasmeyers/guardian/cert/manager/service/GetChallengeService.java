package be.nicholasmeyers.guardian.cert.manager.service;

import be.nicholasmeyers.guardian.cert.manager.exception.AuthorizationNotFoundException;
import be.nicholasmeyers.guardian.cert.manager.repository.ChallengeRepository;
import org.springframework.stereotype.Service;

import java.util.Optional;

@Service
public class GetChallengeService {

    private final ChallengeRepository challengeRepository;

    public GetChallengeService(ChallengeRepository challengeRepository) {
        this.challengeRepository = challengeRepository;
    }

    public String getAuthorizationByToken(String token) {
        Optional<String> authorization = challengeRepository.getAuthorizationByToken(token);
        if (authorization.isEmpty()) {
            throw new AuthorizationNotFoundException("No authorization found for token: " + token);
        }
        return authorization.get();
    }


}
