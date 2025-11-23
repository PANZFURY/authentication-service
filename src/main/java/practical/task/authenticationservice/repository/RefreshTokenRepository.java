package practical.task.authenticationservice.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import practical.task.authenticationservice.model.RefreshToken;

import java.util.Optional;

public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {
    Optional<RefreshToken> findByJti(String jti);
}