package com.lisovskyi.security.autoconfigure.security.jwt;

import io.jsonwebtoken.security.JwkSetBuilder;
import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.RsaPublicJwk;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Publishes the verification keys. Registered by {@code SecurityAutoConfiguration} only when
 * this service holds a private key (i.e. it issues tokens): a condition placed on this class
 * would not apply, because the bean is created by a {@code @Bean} method.
 */
@RestController
public class JwksController {

    private final JwtService jwtService;

    public JwksController(final JwtService jwtService) {
        this.jwtService = jwtService;
    }

    @GetMapping("/.well-known/jwks.json")
    public Map<String, Object> jwks() {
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

        return jwkSetBuilder.build();
    }
}
