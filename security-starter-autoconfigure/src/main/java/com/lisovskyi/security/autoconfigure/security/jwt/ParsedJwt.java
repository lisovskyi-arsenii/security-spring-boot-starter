package com.lisovskyi.security.autoconfigure.security.jwt;

import io.jsonwebtoken.Claims;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Instant;
import java.util.Date;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * A token whose signature, expiry and issuer have already been verified, so callers can read
 * everything they need from one parse instead of re-verifying the signature per accessor.
 */
public record ParsedJwt(
        @NonNull String rawToken,
        @Nullable String subject,
        @Nullable String jti,
        @Nullable Instant expiration,
        @NonNull Map<String, Object> claims
) {
    public static ParsedJwt from(@NonNull String rawToken, @NonNull Claims jjwtClaims) {
        Date exp = jjwtClaims.getExpiration();
        return new ParsedJwt(
                rawToken,
                jjwtClaims.getSubject(),
                jjwtClaims.getId(),
                exp != null ? exp.toInstant() : null,
                Map.copyOf(jjwtClaims)
        );
    }

    public static ParsedJwt from(@NonNull String rawToken, @NonNull Jwt springJwt) {
        return new ParsedJwt(
                rawToken,
                springJwt.getSubject(),
                springJwt.getId(),
                springJwt.getExpiresAt(),
                // A claim may be present with a null value, which Map.copyOf rejects.
                springJwt.getClaims().entrySet().stream()
                        .filter(claim -> claim.getValue() != null)
                        .collect(Collectors.toUnmodifiableMap(Map.Entry::getKey, Map.Entry::getValue))
        );
    }
}
