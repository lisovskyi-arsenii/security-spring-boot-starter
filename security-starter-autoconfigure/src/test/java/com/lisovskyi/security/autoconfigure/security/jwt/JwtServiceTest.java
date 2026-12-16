package com.lisovskyi.security.autoconfigure.security.jwt;

import com.lisovskyi.security.autoconfigure.TestProperties;
import com.lisovskyi.security.autoconfigure.security.SecurityPrincipal;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Covers the key-rotation path specifically: a token signed with what USED to be the
 * current key must still validate once that key becomes "previous" and a new key takes
 * over signing. This is exactly the scenario a real rotation goes through and isn't
 * exercised by anything else - unit or app-level - so it lives here, next to JwtService.
 */
class JwtServiceTest {

    private static String keyA;
    private static String keyB;

    @BeforeAll
    static void generateKeys() throws Exception {
        keyA = generateBase64PrivateKey();
        keyB = generateBase64PrivateKey();
    }

    private static String generateBase64PrivateKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        return Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded());
    }

    private JwtProperties propertiesFor(String privateKey, String previousPrivateKey) {
        Map<String, String> source = new HashMap<>();
        source.put("app.jwt.private-key", privateKey);
        if (previousPrivateKey != null) {
            source.put("app.jwt.previous-private-key", previousPrivateKey);
        }
        source.put("app.jwt.issuer", "rotation-test");
        source.put("app.jwt.access-token-expiration", "900000");
        return TestProperties.jwt(source);
    }

    private SecurityPrincipal testPrincipal() {
        return new SecurityPrincipal() {
            @Override
            public Long getId() {
                return 1L;
            }

            @Override
            public String getRole() {
                return "USER";
            }

            @Override
            public String getPassword() {
                return null;
            }

            @Override
            public @NonNull String getUsername() {
                return "user@sentio.dev";
            }
        };
    }

    @Test
    void rotation_tokenSignedWithFormerCurrentKey_isAcceptedOnceItBecomesPrevious() {
        // Before rotation: keyA is the only active key.
        JwtService before = new JwtService(propertiesFor(keyA, null));
        String tokenFromOldKey = before.generateToken(testPrincipal(), Map.of());

        // After rotation: keyB signs new tokens, keyA is kept only for verifying old ones.
        JwtService after = new JwtService(propertiesFor(keyB, keyA));

        assertThat(after.isTokenValid(tokenFromOldKey)).isTrue();
    }

    @Test
    void rotation_tokensFromTheNewCurrentKey_areAlsoAccepted() {
        JwtService after = new JwtService(propertiesFor(keyB, keyA));
        String tokenFromNewKey = after.generateToken(testPrincipal(), Map.of());

        assertThat(after.isTokenValid(tokenFromNewKey)).isTrue();
    }

    @Test
    void withoutRotationConfigured_tokenFromAnUnrelatedKeyIsRejected() {
        JwtService serviceA = new JwtService(propertiesFor(keyA, null));
        String tokenFromA = serviceA.generateToken(testPrincipal(), Map.of());

        // serviceB was never told about keyA (no previous-key configured) - must reject.
        JwtService serviceB = new JwtService(propertiesFor(keyB, null));

        assertThat(serviceB.isTokenValid(tokenFromA)).isFalse();
    }

    // ---- previous-private-key edge cases -------------------------------
    //
    // A blank previous-private-key is not a hypothetical: Doppler/k8s secret
    // templating can easily produce an empty string instead of an absent key
    // when a rotation isn't in progress. That must not be treated as "a
    // previous key is configured" - the constructor should just ignore it,
    // not try to decode zero bytes as an RSA key and blow up bean creation.

    @Test
    void nullPreviousPrivateKey_isTreatedAsNotConfigured() {
        JwtService service = new JwtService(propertiesFor(keyA, null));

        assertThat(service.getPreviousPublicKey()).isNull();
        assertThat(service.getPreviousKeyId()).isNull();
    }

    @Test
    void emptyPreviousPrivateKey_isTreatedAsNotConfigured() {
        JwtService service = new JwtService(propertiesFor(keyA, ""));

        assertThat(service.getPreviousPublicKey()).isNull();
        assertThat(service.getPreviousKeyId()).isNull();
    }

    @Test
    void blankPreviousPrivateKey_isTreatedAsNotConfigured() {
        JwtService service = new JwtService(propertiesFor(keyA, "   "));

        assertThat(service.getPreviousPublicKey()).isNull();
        assertThat(service.getPreviousKeyId()).isNull();
    }

    @Test
    void presentPreviousPrivateKey_isActuallyDecodedAndExposed() {
        JwtService service = new JwtService(propertiesFor(keyB, keyA));

        assertThat(service.getPreviousPublicKey()).isNotNull();
        assertThat(service.getPreviousKeyId())
                .isNotNull()
                .isNotEqualTo(service.getKeyId());
    }

    // ---- parseJwtToken: the single-parse path used by JwtAuthFilter ----------

    @Test
    void parseJwtToken_returnsSubjectClaimsAndExpirationFromOneParse() {
        JwtService service = new JwtService(propertiesFor(keyA, null));
        String token = service.generateToken(testPrincipal(), Map.of("org_id", "42"));

        ParsedJwt parsed = service.parseJwtToken(token).orElseThrow();

        assertThat(parsed.rawToken()).isEqualTo(token);
        assertThat(parsed.subject()).isEqualTo("1");
        assertThat(parsed.claims()).containsEntry("org_id", "42");
        assertThat(parsed.expiration()).isAfter(java.time.Instant.now());
    }

    @Test
    void parseJwtToken_acceptsTokenSignedWithThePreviousKey_duringRotation() {
        String tokenFromOldKey = new JwtService(propertiesFor(keyA, null))
                .generateToken(testPrincipal(), Map.of());

        JwtService afterRotation = new JwtService(propertiesFor(keyB, keyA));

        assertThat(afterRotation.parseJwtToken(tokenFromOldKey)).isPresent();
    }

    @Test
    void parseJwtToken_rejectsTokenFromAnUnrelatedKey() {
        String foreignToken = new JwtService(propertiesFor(keyA, null))
                .generateToken(testPrincipal(), Map.of());

        assertThat(new JwtService(propertiesFor(keyB, null)).parseJwtToken(foreignToken)).isEmpty();
    }

    @Test
    void parseJwtToken_rejectsTokenWithADifferentIssuer() {
        String tokenFromOtherIssuer = new JwtService(TestProperties.jwt(Map.of(
                "app.jwt.private-key", keyA,
                "app.jwt.issuer", "someone-else"))).generateToken(testPrincipal(), Map.of());

        JwtService service = new JwtService(propertiesFor(keyA, null));

        assertThat(service.parseJwtToken(tokenFromOtherIssuer)).isEmpty();
    }

    @Test
    void parseJwtToken_rejectsGarbage() {
        JwtService service = new JwtService(propertiesFor(keyA, null));

        assertThat(service.parseJwtToken("not-a-jwt")).isEmpty();
    }

    // ---- Static Validator edge cases -------------------------------

    @Test
    void validator_withPublicKeyOnly_validatesTokenCorrectly() throws Exception {
        // Issuer has private key
        JwtService issuer = new JwtService(propertiesFor(keyA, null));
        String token = issuer.generateToken(testPrincipal(), Map.of());

        // Validator has public key only
        JwtService validator = new JwtService(TestProperties.jwt(Map.of(
                "app.jwt.public-key", deriveBase64PublicKey(keyA),
                "app.jwt.issuer", "rotation-test")));

        assertThat(validator.isTokenValid(token)).isTrue();
    }

    @Test
    void validator_withPublicKeyOnly_cannotGenerateTokens() throws Exception {
        JwtService validator = new JwtService(TestProperties.jwt(Map.of(
                "app.jwt.public-key", deriveBase64PublicKey(keyA),
                "app.jwt.issuer", "rotation-test")));

        org.junit.jupiter.api.Assertions.assertThrows(UnsupportedOperationException.class, () -> {
            validator.generateToken(testPrincipal(), Map.of());
        });
    }

    // ---- Configuration validation -------------------------------

    @Test
    void configuration_withMultipleKeys_throwsException() throws Exception {
        JwtProperties invalidProps = TestProperties.jwt(Map.of(
                "app.jwt.private-key", keyA,
                "app.jwt.public-key", deriveBase64PublicKey(keyA)));

        org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class, () -> {
            new JwtService(invalidProps);
        });
    }

    @Test
    void configuration_withNoKeys_throwsException() {
        JwtProperties invalidProps = TestProperties.jwt(Map.of());

        org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class, () -> {
            new JwtService(invalidProps);
        });
    }

    private static String deriveBase64PublicKey(String base64PrivateKey) throws Exception {
        byte[] keyBytes = java.util.Base64.getDecoder().decode(base64PrivateKey);
        java.security.KeyFactory kf = java.security.KeyFactory.getInstance("RSA");
        java.security.interfaces.RSAPrivateCrtKey privKey = (java.security.interfaces.RSAPrivateCrtKey) kf.generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(keyBytes));
        java.security.spec.RSAPublicKeySpec pubSpec = new java.security.spec.RSAPublicKeySpec(privKey.getModulus(), privKey.getPublicExponent());
        java.security.PublicKey pubKey = kf.generatePublic(pubSpec);
        return java.util.Base64.getEncoder().encodeToString(pubKey.getEncoded());
    }

    @Test
    void twoTokensForTheSameSubjectAreNeverIdentical() {
        // Otherwise revoking one of them on logout revokes the other one too.
        JwtService service = new JwtService(propertiesFor(keyA, null));

        assertThat(service.generateToken("1", Map.of())).isNotEqualTo(service.generateToken("1", Map.of()));
    }

    @Test
    void anIdGivenByTheCallerIsKept() {
        JwtService service = new JwtService(propertiesFor(keyA, null));

        String token = service.generateToken("1", Map.of("jti", "my-id"));

        assertThat(service.parseJwtToken(token)).get().extracting(ParsedJwt::jti).isEqualTo("my-id");
    }

    @Test
    void aClaimWithoutAValueDoesNotBreakParsing() {
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "RS256")
                .claim("sub", "1")
                .claim("nothing", null)
                .build();

        assertThat(ParsedJwt.from("token", jwt).claims()).containsEntry("sub", "1").doesNotContainKey("nothing");
    }
}
