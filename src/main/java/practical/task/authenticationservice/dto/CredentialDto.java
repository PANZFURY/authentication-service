package practical.task.authenticationservice.dto;

public record CredentialDto(Long userId,
                            String username,
                            String password,
                            String role,
                            Boolean active) {}
