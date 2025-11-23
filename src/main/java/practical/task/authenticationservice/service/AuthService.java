package practical.task.authenticationservice.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import practical.task.authenticationservice.dto.request.AuthRequest;
import practical.task.authenticationservice.dto.request.RefreshRequest;
import practical.task.authenticationservice.dto.response.AuthResponse;

public interface AuthService {
    AuthResponse login(AuthRequest request);
    AuthResponse refresh(RefreshRequest request);
    void revokeRefreshToken(String jti);
    Jws<Claims> validateToken(String token);
}