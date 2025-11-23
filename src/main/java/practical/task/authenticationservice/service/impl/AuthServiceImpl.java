package practical.task.authenticationservice.service.impl;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import jakarta.persistence.EntityNotFoundException;
import practical.task.authenticationservice.dto.request.AuthRequest;
import practical.task.authenticationservice.dto.request.RefreshRequest;
import practical.task.authenticationservice.dto.response.AuthResponse;
import practical.task.authenticationservice.model.Credential;
import practical.task.authenticationservice.model.RefreshToken;
import practical.task.authenticationservice.repository.CredentialRepository;
import practical.task.authenticationservice.repository.RefreshTokenRepository;
import practical.task.authenticationservice.service.AuthService;
import practical.task.authenticationservice.service.JwtProvider;

import java.time.Instant;

@Service
public class AuthServiceImpl implements AuthService {

    private final CredentialRepository credentialRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final JwtProvider jwtProvider;
    private final BCryptPasswordEncoder passwordEncoder;

    @Autowired
    public AuthServiceImpl(CredentialRepository credentialRepository,
                           RefreshTokenRepository refreshTokenRepository,
                           JwtProvider jwtProvider,
                           BCryptPasswordEncoder passwordEncoder) {
        this.credentialRepository = credentialRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.jwtProvider = jwtProvider;
        this.passwordEncoder = passwordEncoder;
    }

    @Bean
    public BCryptPasswordEncoder bCryptPasswordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Transactional
    @Override
    public AuthResponse login(AuthRequest request) {
        System.out.println(request.username());
        Credential cred = credentialRepository.findByUsername(request.username())
                .orElseThrow(() -> new EntityNotFoundException("Invalid username or password"));

        if (!cred.isActive()) throw new EntityNotFoundException("Credential is disabled");

        if (!passwordEncoder.matches(request.password(), cred.getPasswordHash())) {
            throw new EntityNotFoundException("Invalid username or password");
        }

        String access = jwtProvider.generateAccessToken(cred.getUserId(), cred.getRole());
        String refresh = jwtProvider.generateRefreshToken(cred.getUserId());

        Jws<io.jsonwebtoken.Claims> parsed = jwtProvider.validateToken(refresh);
        String jti = parsed.getBody().getId();
        RefreshToken rt = new RefreshToken();
        rt.setCredentialId(cred.getId());
        rt.setJti(jti);
        rt.setTokenValue(refresh);
        rt.setIssuedAt(Instant.ofEpochMilli(parsed.getBody().getIssuedAt().getTime()));
        rt.setExpiresAt(Instant.ofEpochMilli(parsed.getBody().getExpiration().getTime()));
        refreshTokenRepository.save(rt);

        return new AuthResponse(access, refresh, jwtProvider.getAccessTtlMs(), jwtProvider.getRefreshTtlMs());
    }

    @Transactional
    @Override
    public AuthResponse refresh(RefreshRequest request) {
        String token = request.refreshToken();
        Jws<Claims> parsed;
        try {
            parsed = jwtProvider.validateToken(token);
        } catch (Exception e) {
            throw new EntityNotFoundException("Invalid refresh token");
        }
        String jti = parsed.getBody().getId();
        Long userId = null;
        if (parsed.getBody().getSubject() != null && !parsed.getBody().getSubject().isBlank()) {
            userId = Long.parseLong(parsed.getBody().getSubject());
        }
        RefreshToken stored = refreshTokenRepository.findByJti(jti)
                .orElseThrow(() -> new EntityNotFoundException("Refresh token not found"));
        if (stored.isRevoked() || stored.getExpiresAt().isBefore(Instant.now())) {
            throw new EntityNotFoundException("Refresh token invalid/expired");
        }

        stored.setRevoked(true);
        refreshTokenRepository.save(stored);

        Credential cred = credentialRepository.findById(stored.getCredentialId())
                .orElseThrow(() -> new EntityNotFoundException("Credential not found"));

        String newAccess = jwtProvider.generateAccessToken(cred.getUserId(), cred.getRole());
        String newRefresh = jwtProvider.generateRefreshToken(cred.getUserId());
        Jws<Claims> newParsed = jwtProvider.validateToken(newRefresh);

        RefreshToken newStored = new RefreshToken();

        newStored.setCredentialId(cred.getId());
        newStored.setJti(newParsed.getBody().getId());
        newStored.setTokenValue(newRefresh);
        newStored.setIssuedAt(Instant.ofEpochMilli(newParsed.getBody().getIssuedAt().getTime()));
        newStored.setExpiresAt(Instant.ofEpochMilli(newParsed.getBody().getExpiration().getTime()));

        refreshTokenRepository.save(newStored);

        return new AuthResponse(newAccess, newRefresh, jwtProvider.getAccessTtlMs(), jwtProvider.getRefreshTtlMs());
    }

    @Transactional
    @Override
    public void revokeRefreshToken(String jti) {
        RefreshToken token = refreshTokenRepository.findByJti(jti)
                .orElseThrow(() -> new EntityNotFoundException("Refresh token not found"));
        token.setRevoked(true);
        refreshTokenRepository.save(token);
    }

    @Override
    public Jws<Claims> validateToken(String token) {
        return jwtProvider.validateToken(token);
    }
}
