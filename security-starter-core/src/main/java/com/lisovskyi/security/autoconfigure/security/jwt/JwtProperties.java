package com.lisovskyi.security.autoconfigure.security.jwt;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Configuration for {@code app.jwt.*}. Exactly one of {@code privateKey}, {@code publicKey}
 * or {@code jwksUri} must be set (enforced by {@code JwtService}).
 *
 * @param privateKey             Base64 PKCS#8 RSA private key; the service issues and verifies tokens
 * @param previousPrivateKey     previous private key, kept only to verify tokens during key rotation
 * @param publicKey              Base64 X.509 RSA public key; the service only verifies tokens
 * @param previousPublicKey      previous public key, used during key rotation in verify-only mode
 * @param jwksUri                JWKS endpoint of an external issuer; the service only verifies tokens
 * @param accessTokenExpiration  access token lifetime in milliseconds (default 15 minutes)
 * @param refreshTokenExpiration refresh token lifetime in milliseconds (default 7 days)
 * @param issuer                 required {@code iss} claim; also written into issued tokens
 */
@ConfigurationProperties(prefix = "app.jwt")
public record JwtProperties(
        String privateKey,
        String previousPrivateKey,

        String publicKey,
        String previousPublicKey,

        String jwksUri,

        @DefaultValue("900000") long accessTokenExpiration,
        @DefaultValue("604800000") long refreshTokenExpiration,

        @DefaultValue("lisovskyi-security-service") String issuer
) {}
