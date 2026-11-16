package com.lisovskyi.security.autoconfigure.security.jwt;

import org.junit.jupiter.api.Test;

import java.util.function.BooleanSupplier;

import static org.assertj.core.api.Assertions.assertThat;

class InMemoryJwtBlacklistServiceTest {

    private static final long ONE_MINUTE = 60_000L;

    private final InMemoryJwtBlacklistService blacklist = new InMemoryJwtBlacklistService();

    private static long in(long millis) {
        return System.currentTimeMillis() + millis;
    }

    @Test
    void aBlacklistedTokenIsReportedAndOthersAreNot() {
        blacklist.addToBlacklist("token-a", in(ONE_MINUTE));

        assertThat(blacklist.isBlacklisted("token-a")).isTrue();
        assertThat(blacklist.isBlacklisted("token-b")).isFalse();
    }

    @Test
    void aTokenThatHasAlreadyExpiredIsNotStored() {
        blacklist.addToBlacklist("stale", in(-1_000));

        assertThat(blacklist.isBlacklisted("stale")).isFalse();
    }

    @Test
    void anEntryDisappearsOnceTheTokenWouldHaveExpired() throws Exception {
        blacklist.addToBlacklist("short-lived", in(150));
        assertThat(blacklist.isBlacklisted("short-lived")).isTrue();

        assertThat(eventually(() -> !blacklist.isBlacklisted("short-lived"))).isTrue();
    }

    @Test
    void removeFromBlacklistForgetsOnlyThatToken() {
        blacklist.addToBlacklist("keep", in(ONE_MINUTE));
        blacklist.addToBlacklist("drop", in(ONE_MINUTE));

        blacklist.removeFromBlacklist("drop");

        assertThat(blacklist.isBlacklisted("drop")).isFalse();
        assertThat(blacklist.isBlacklisted("keep")).isTrue();
    }

    @Test
    void clearBlacklistForgetsEverything() {
        blacklist.addToBlacklist("one", in(ONE_MINUTE));
        blacklist.addToBlacklist("two", in(ONE_MINUTE));

        blacklist.clearBlacklist();

        assertThat(blacklist.isBlacklisted("one")).isFalse();
        assertThat(blacklist.isBlacklisted("two")).isFalse();
    }

    @Test
    void blacklistingTheSameTokenTwiceIsHarmless() {
        blacklist.addToBlacklist("twice", in(ONE_MINUTE));
        blacklist.addToBlacklist("twice", in(ONE_MINUTE));

        assertThat(blacklist.isBlacklisted("twice")).isTrue();
    }

    private static boolean eventually(BooleanSupplier condition) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 3_000;
        while (System.currentTimeMillis() < deadline) {
            if (condition.getAsBoolean()) {
                return true;
            }
            Thread.sleep(50);
        }
        return condition.getAsBoolean();
    }
}
