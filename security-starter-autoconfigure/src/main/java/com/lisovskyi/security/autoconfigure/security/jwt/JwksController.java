package com.lisovskyi.security.autoconfigure.security.jwt;

import io.jsonwebtoken.security.JwkSetBuilder;
import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.RsaPublicJwk;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.util.Map;

/**
 * Publishes the verification keys. Registered by {@code SecurityAutoConfiguration} only when
 * this service holds a private key ({@code app.jwt.private-key}): the condition has to sit on the
 * {@code @Bean} method there, because a condition on this class is ignored for beans created by a
 * factory method. The response is cacheable for {@link #CACHE_MAX_AGE} so clients and gateways do
 * not refetch the key set on every token.
 */
@RestController
public class JwksController {

    private static final Duration CACHE_MAX_AGE = Duration.ofMinutes(15);

    private final JwtService jwtService;

    public JwksController(final JwtService jwtService) {
        this.jwtService = jwtService;
    }

    @GetMapping("/.well-known/jwks.json")
    public ResponseEntity<Map<String, Object>> jwks() {
        RsaPublicJwk jwk = Jwks.builder()
                .key(jwtService.getPublicKey())
                .id(jwtService.getKeyId())
                .build();

        JwkSetBuilder jwkSetBuilder = Jwks.set();
        jwkSetBuilder.add(jwk);
        if (jwtService.getPreviousPublicKey() != null) {
            RsaPublicJwk previousJwk = Jwks.builder()
                    .key(jwtService.getPreviousPublicKey())
                    .id(jwtService.getPreviousKeyId())
                    .build();
            jwkSetBuilder.add(previousJwk);
        }

        return ResponseEntity.ok()
                .cacheControl(CacheControl.maxAge(CACHE_MAX_AGE).cachePublic())
                .body(jwkSetBuilder.build());
    }
}
