package com.lisovskyi.security.autoconfigure.security.jwt;

import com.lisovskyi.security.autoconfigure.TestProperties;
import com.sun.net.httpserver.HttpServer;
import io.jsonwebtoken.Jwts;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * JWKS-URI mode has no local key at all: tokens are verified against a remote key set. A tiny
 * in-process HTTP server stands in for the identity provider so the real decoder is exercised.
 */
class JwtServiceJwksModeTest {

    private static final String KEY_ID = "idp-key-1";
    private static final String TRUSTED_ISSUER = "https://idp.example.com";

    private static KeyPair idpKeys;
    private static HttpServer server;
    private static String jwksUri;

    @BeforeAll
    static void startIdentityProvider() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        idpKeys = generator.generateKeyPair();

        byte[] body = jwksJson((RSAPublicKey) idpKeys.getPublic()).getBytes(StandardCharsets.UTF_8);
        server = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
        server.createContext("/jwks.json", exchange -> {
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        jwksUri = "http://localhost:" + server.getAddress().getPort() + "/jwks.json";
    }

    @AfterAll
    static void stopIdentityProvider() {
        server.stop(0);
    }

    private static String jwksJson(RSAPublicKey key) {
        return "{\"keys\":[{\"kty\":\"RSA\",\"use\":\"sig\",\"alg\":\"RS256\",\"kid\":\"" + KEY_ID
                + "\",\"n\":\"" + base64Url(key.getModulus()) + "\",\"e\":\"" + base64Url(key.getPublicExponent())
                + "\"}]}";
    }

    private static String base64Url(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length > 1 && bytes[0] == 0) {
            bytes = java.util.Arrays.copyOfRange(bytes, 1, bytes.length);
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String tokenFor(String issuer, Instant expiresAt) {
        return Jwts.builder()
                .header().keyId(KEY_ID).and()
                .subject("7")
                .issuer(issuer)
                .issuedAt(Date.from(Instant.now().minusSeconds(60)))
                .expiration(Date.from(expiresAt))
                .claim("org_id", "42")
                .signWith(idpKeys.getPrivate(), Jwts.SIG.RS256)
                .compact();
    }

    private JwtService jwksService() {
        return new JwtService(TestProperties.jwt(Map.of(
                "app.jwt.jwks-uri", jwksUri,
                "app.jwt.issuer", TRUSTED_ISSUER)));
    }

    @Test
    void parseJwtToken_verifiesAgainstTheRemoteKeySetAndReturnsTheClaims() {
        String token = tokenFor(TRUSTED_ISSUER, Instant.now().plusSeconds(300));

        ParsedJwt parsed = jwksService().parseJwtToken(token).orElseThrow();

        assertThat(parsed.subject()).isEqualTo("7");
        assertThat(parsed.claims()).containsEntry("org_id", "42");
        assertThat(parsed.expiration()).isAfter(Instant.now());
    }

    @Test
    void parseJwtToken_rejectsATokenFromAnIssuerThatIsNotTheConfiguredOne() {
        String token = tokenFor("https://evil.example.com", Instant.now().plusSeconds(300));

        assertThat(jwksService().parseJwtToken(token)).isEmpty();
    }

    @Test
    void parseJwtToken_rejectsAnExpiredToken() {
        String token = tokenFor(TRUSTED_ISSUER, Instant.now().minusSeconds(3600));

        assertThat(jwksService().parseJwtToken(token)).isEmpty();
    }

    @Test
    void parseJwtToken_rejectsATokenSignedWithAnUnknownKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        String forged = Jwts.builder()
                .header().keyId(KEY_ID).and()
                .subject("7")
                .issuer(TRUSTED_ISSUER)
                .expiration(Date.from(Instant.now().plusSeconds(300)))
                .signWith(generator.generateKeyPair().getPrivate(), Jwts.SIG.RS256)
                .compact();

        assertThat(jwksService().parseJwtToken(forged)).isEmpty();
    }
}
