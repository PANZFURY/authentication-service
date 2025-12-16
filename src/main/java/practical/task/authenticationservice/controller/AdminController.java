package practical.task.authenticationservice.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import practical.task.authenticationservice.dto.CredentialDto;
import practical.task.authenticationservice.model.Credential;
import practical.task.authenticationservice.service.impl.CredentialServiceImpl;

import java.util.List;

@RestController
@RequestMapping("/admin/credentials")
@PreAuthorize("hasRole('ADMIN')")
public class AdminController {

    private final CredentialServiceImpl credentialService;

    public AdminController(CredentialServiceImpl credentialService) {
        this.credentialService = credentialService;
    }

    @GetMapping
    public ResponseEntity<List<Credential>> listAll() {
        return ResponseEntity.ok(credentialService.listAll());
    }

    @GetMapping("/{id}")
    public ResponseEntity<Credential> getOne(@PathVariable Long id) {
        return ResponseEntity.ok(credentialService.getOne(id));
    }

    @PostMapping
    public ResponseEntity<Credential> create(@RequestBody CredentialDto dto) {
        Credential c = credentialService.create(dto);
        return ResponseEntity.status(201).body(c);
    }

    @PutMapping("/{id}")
    public ResponseEntity<Credential> update(@PathVariable Long id, @RequestBody CredentialDto dto) {
        return ResponseEntity.ok(credentialService.update(id, dto));
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable Long id) {
        credentialService.delete(id);
        return ResponseEntity.noContent().build();
    }
}
