package com.lisovskyi.security.autoconfigure.security.jwt;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** Covers the default {@code hashToken} that every blacklist implementation shares. */
class JwtBlacklistServiceTest {

    private final JwtBlacklistService service = new JwtBlacklistService() {
        @Override
        public void addToBlacklist(String jwt, long expirationTimeInMillis) {
        }

        @Override
        public boolean isBlacklisted(String jwt) {
            return false;
        }

        @Override
        public void removeFromBlacklist(String jwt) {
        }

        @Override
        public void clearBlacklist() {
        }
    };

    @Test
    void hashMatchesTheKnownSha256TestVector() {
        assertThat(service.hashToken("abc"))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    @Test
    void hashIsDeterministicAndNeverContainsTheToken() {
        String jwt = "header.payload.signature";

        assertThat(service.hashToken(jwt)).isEqualTo(service.hashToken(jwt)).doesNotContain(jwt).hasSize(64);
    }

    @Test
    void differentTokensGetDifferentHashes() {
        assertThat(service.hashToken("a")).isNotEqualTo(service.hashToken("b"));
    }
}
