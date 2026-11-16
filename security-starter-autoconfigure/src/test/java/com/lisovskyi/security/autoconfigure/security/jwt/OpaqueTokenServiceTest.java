package com.lisovskyi.security.autoconfigure.security.jwt;

import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.HashSet;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class OpaqueTokenServiceTest {

    private final OpaqueTokenService service = new OpaqueTokenService();

    @Test
    void generatedTokenIs256BitsOfUrlSafeBase64WithoutPadding() {
        String token = service.generate();

        assertThat(token).hasSize(43).matches("[A-Za-z0-9_-]+");
        assertThat(Base64.getUrlDecoder().decode(token)).hasSize(32);
    }

    @Test
    void generatedTokensDoNotRepeat() {
        Set<String> seen = new HashSet<>();

        for (int i = 0; i < 1_000; i++) {
            seen.add(service.generate());
        }

        assertThat(seen).hasSize(1_000);
    }

    @Test
    void hashMatchesTheKnownSha256TestVector() {
        // FIPS 180-2 test vector for SHA-256("abc")
        assertThat(service.hash("abc"))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    @Test
    void hashIsLowercaseHexAndDeterministic() {
        String token = service.generate();

        assertThat(service.hash(token)).hasSize(64).matches("[0-9a-f]+").isEqualTo(service.hash(token));
    }

    @Test
    void differentTokensGetDifferentHashes() {
        assertThat(service.hash(service.generate())).isNotEqualTo(service.hash(service.generate()));
    }

    @Test
    void theHashNeverContainsTheRawToken() {
        String token = service.generate();

        assertThat(service.hash(token)).doesNotContain(token);
    }
}
