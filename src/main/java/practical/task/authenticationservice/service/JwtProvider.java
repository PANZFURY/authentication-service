package practical.task.authenticationservice.service;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import lombok.Getter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.security.Key;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;

@Component
public class JwtProvider {

    private final Key key;
    @Getter
    private final long accessTtlMs;
    @Getter
    private final long refreshTtlMs;

    public JwtProvider(
            @Value("${AUTH_JWT_SECRET}") String secret,
            @Value("${AUTH_ACCESS_TOKEN_TTL_MS:900000}") long accessTtlMs,
            @Value("${AUTH_REFRESH_TOKEN_TTL_MS:604800000}") long refreshTtlMs
    ) {
        this.key = Keys.hmacShaKeyFor(secret.getBytes());
        this.accessTtlMs = accessTtlMs;
        this.refreshTtlMs = refreshTtlMs;
    }

    public String generateAccessToken(Long userId, String role) {
        Instant now = Instant.now();
        Instant exp = now.plusMillis(accessTtlMs);
        return Jwts.builder()
                .setSubject(userId == null ? "" : userId.toString())
                .setId(UUID.randomUUID().toString())
                .claim("roles", List.of(role))
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(exp))
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
    }

    public String generateRefreshToken(Long userId) {
        Instant now = Instant.now();
        Instant exp = now.plusMillis(refreshTtlMs);

        return Jwts.builder()
                .setSubject(userId == null ? "" : userId.toString())
                .setId(UUID.randomUUID().toString()) //jti sad:(
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(exp))
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
    }

    public Jws<Claims> validateToken(String token) throws JwtException {
        return Jwts.parser().setSigningKey(key).build().parseClaimsJws(token);
    }

}
