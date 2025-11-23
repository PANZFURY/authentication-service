package practical.task.authenticationservice.service.impl;

import jakarta.persistence.EntityExistsException;
import jakarta.persistence.EntityNotFoundException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import practical.task.authenticationservice.dto.CredentialDto;
import practical.task.authenticationservice.model.Credential;
import practical.task.authenticationservice.repository.CredentialRepository;
import practical.task.authenticationservice.service.CredentialService;

import java.util.List;

@Service
public class CredentialServiceImpl implements CredentialService {

    private final CredentialRepository credentialRepository;
    private final BCryptPasswordEncoder passwordEncoder;

    @Autowired
    public CredentialServiceImpl(CredentialRepository credentialRepository,
                                 BCryptPasswordEncoder passwordEncoder) {
        this.credentialRepository = credentialRepository;
        this.passwordEncoder = passwordEncoder;
    }

    public List<Credential> listAll() {
        return credentialRepository.findAll();
    }

    public Credential getOne(Long id) {
        return credentialRepository.findById(id)
                .orElseThrow(() -> new EntityNotFoundException("Credential not found"));
    }

    @Transactional
    public Credential create(CredentialDto dto) {
        if (credentialRepository.findByUsername(dto.username()).isPresent()) {
            throw new EntityExistsException("Username already exists");
        }
        Credential c = new Credential();
        c.setUserId(dto.userId());
        c.setUsername(dto.username());
        c.setPasswordHash(passwordEncoder.encode(dto.password()));
        c.setRole(dto.role() == null ? "ROLE_USER" : dto.role());
        c.setActive(dto.active() == null ? true : dto.active());
        return credentialRepository.save(c);
    }

    @Transactional
    public Credential update(Long id, CredentialDto dto) {
        Credential c = credentialRepository.findById(id)
                .orElseThrow(() -> new EntityNotFoundException("Credential not found"));
        if (dto.userId() != null) c.setUserId(dto.userId());
        if (dto.username() != null) c.setUsername(dto.username());
        if (dto.password() != null) c.setPasswordHash(passwordEncoder.encode(dto.password()));
        if (dto.role() != null) c.setRole(dto.role());
        if (dto.active() != null) c.setActive(dto.active());
        return credentialRepository.save(c);
    }

    @Transactional
    public void delete(Long id) {
        Credential c = credentialRepository.findById(id)
                .orElseThrow(() -> new EntityNotFoundException("Credential not found"));
        credentialRepository.delete(c);
    }
}
