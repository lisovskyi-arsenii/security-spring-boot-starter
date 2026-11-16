package com.lisovskyi.security.autoconfigure.security.jwt;

import com.lisovskyi.security.autoconfigure.TestProperties;
import io.jsonwebtoken.security.Jwk;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.Collection;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class JwksControllerTest {

    private static String currentKey;
    private static String previousKey;

    @BeforeAll
    static void generateKeys() throws Exception {
        currentKey = newPrivateKey();
        previousKey = newPrivateKey();
    }

    private static String newPrivateKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return Base64.getEncoder().encodeToString(generator.generateKeyPair().getPrivate().getEncoded());
    }

    @SuppressWarnings("unchecked")
    private static Collection<Jwk<?>> keysOf(Map<String, Object> jwkSet) {
        return (Collection<Jwk<?>>) jwkSet.get("keys");
    }

    @Test
    void publishesTheCurrentPublicKeyUnderItsKeyId() {
        JwtService service = new JwtService(TestProperties.jwt(Map.of("app.jwt.private-key", currentKey)));

        Collection<Jwk<?>> keys = keysOf(new JwksController(service).jwks().getBody());

        assertThat(keys).hasSize(1);
        Jwk<?> jwk = keys.iterator().next();
        assertThat(jwk.getId()).isEqualTo(service.getKeyId());
        assertThat(jwk.get("kty")).isEqualTo("RSA");
    }

    @Test
    void neverExposesPrivateKeyMaterial() {
        JwtService service = new JwtService(TestProperties.jwt(Map.of("app.jwt.private-key", currentKey)));

        Jwk<?> jwk = keysOf(new JwksController(service).jwks().getBody()).iterator().next();

        // RFC 7518: d, p, q, dp, dq and qi are the private RSA parameters
        assertThat(jwk.keySet()).doesNotContain("d", "p", "q", "dp", "dq", "qi");
    }

    @Test
    void duringRotationBothTheCurrentAndThePreviousKeyArePublished() {
        JwtService service = new JwtService(TestProperties.jwt(Map.of(
                "app.jwt.private-key", currentKey,
                "app.jwt.previous-private-key", previousKey)));

        Collection<Jwk<?>> keys = keysOf(new JwksController(service).jwks().getBody());

        assertThat(keys).extracting(Jwk::getId)
                .containsExactlyInAnyOrder(service.getKeyId(), service.getPreviousKeyId());
    }
}
