package practical.task.authenticationservice.service;

import practical.task.authenticationservice.dto.CredentialDto;
import practical.task.authenticationservice.model.Credential;

import java.util.List;

public interface CredentialService {
    List<Credential> listAll();
    Credential getOne(Long id);
    Credential create(CredentialDto dto);
    Credential update(Long id, CredentialDto dto);
    void delete(Long id);
}
