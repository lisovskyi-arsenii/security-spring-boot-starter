package com.lisovskyi.security.autoconfigure.security.jwt;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Runs against a real Redis (Testcontainers). Skipped, not failed, when Docker is not available.
 */
@Testcontainers(disabledWithoutDocker = true)
class RedisJwtBlacklistServiceTest {

    private static final String PREFIX = "jwt:blacklist:";
    private static final long ONE_MINUTE = 60_000L;

    @Container
    static final GenericContainer<?> REDIS =
            new GenericContainer<>(DockerImageName.parse("redis:7-alpine")).withExposedPorts(6379);

    private static LettuceConnectionFactory connectionFactory;
    private static StringRedisTemplate template;

    private RedisJwtBlacklistService blacklist;

    @BeforeAll
    static void connect() {
        connectionFactory = new LettuceConnectionFactory(
                new RedisStandaloneConfiguration(REDIS.getHost(), REDIS.getMappedPort(6379)));
        connectionFactory.afterPropertiesSet();
        template = new StringRedisTemplate(connectionFactory);
        template.afterPropertiesSet();
    }

    @AfterAll
    static void disconnect() {
        if (connectionFactory != null) {
            connectionFactory.destroy();
        }
    }

    @BeforeEach
    void emptyRedis() {
        try (RedisConnection connection = connectionFactory.getConnection()) {
            connection.serverCommands().flushAll();
        }
        blacklist = new RedisJwtBlacklistService(template);
    }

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
    void theKeyHoldsTheHashOfTheTokenNeverTheTokenItself() {
        String jwt = "header.payload.signature";

        blacklist.addToBlacklist(jwt, in(ONE_MINUTE));

        Set<String> keys = template.keys(PREFIX + "*");
        assertThat(keys).containsExactly(PREFIX + blacklist.hashToken(jwt));
        assertThat(keys).noneMatch(key -> key.contains(jwt));
    }

    @Test
    void theEntryExpiresTogetherWithTheToken() {
        blacklist.addToBlacklist("ttl-token", in(ONE_MINUTE));

        Long remainingMillis = template.getExpire(PREFIX + blacklist.hashToken("ttl-token"), TimeUnit.MILLISECONDS);

        assertThat(remainingMillis).isNotNull().isPositive().isLessThanOrEqualTo(ONE_MINUTE);
    }

    @Test
    void aTokenThatHasAlreadyExpiredIsNotStored() {
        blacklist.addToBlacklist("stale", in(-1_000));

        assertThat(template.keys(PREFIX + "*")).isEmpty();
        assertThat(blacklist.isBlacklisted("stale")).isFalse();
    }

    @Test
    void theEntryDisappearsOnceTheTokenHasExpired() throws Exception {
        blacklist.addToBlacklist("short-lived", in(400));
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
    void clearBlacklistRemovesBlacklistEntriesButLeavesUnrelatedKeysAlone() {
        template.opsForValue().set("session:42", "unrelated");
        blacklist.addToBlacklist("one", in(ONE_MINUTE));
        blacklist.addToBlacklist("two", in(ONE_MINUTE));

        blacklist.clearBlacklist();

        assertThat(template.keys(PREFIX + "*")).isEmpty();
        assertThat(template.opsForValue().get("session:42")).isEqualTo("unrelated");
    }

    @Test
    void clearBlacklistCopesWithMoreEntriesThanOneDeleteBatch() {
        Map<String, String> many = new HashMap<>();
        for (int i = 0; i < 2_500; i++) {
            many.put(PREFIX + "entry-" + i, "blacklisted");
        }
        template.opsForValue().multiSet(many);
        assertThat(template.keys(PREFIX + "*")).hasSize(2_500);

        blacklist.clearBlacklist();

        assertThat(template.keys(PREFIX + "*")).isEmpty();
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
