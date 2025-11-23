package practical.task.authenticationservice.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import practical.task.authenticationservice.model.Credential;

import java.util.Optional;

public interface CredentialRepository extends JpaRepository<Credential, Long> {
    Optional<Credential> findByUsername(String username);
}
