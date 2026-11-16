package com.lisovskyi.security.autoconfigure.security.jwt;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnSingleCandidate;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.StringRedisTemplate;

/**
 * Kept apart from {@code SecurityAutoConfiguration} so that the ordering constraint actually
 * applies: Spring Boot only sorts classes that go through the deferred auto-configuration import
 * mechanism, i.e. classes listed directly in {@code AutoConfiguration.imports}. Being its own
 * {@code @AutoConfiguration(after = ...)} entry guarantees that {@code DataRedisAutoConfiguration}
 * has created its {@code StringRedisTemplate} before the Redis blacklist is considered; otherwise
 * the application could silently fall back to {@link InMemoryJwtBlacklistService} with a live
 * Redis sitting right there unused.
 *
 * <p>Redis is an optional dependency. Everything that touches Redis types lives in the nested
 * {@link RedisBlacklistConfiguration}, which is skipped entirely when Redis is not on the
 * classpath, and the ordering target is referenced by <em>name</em> so this class still loads
 * without it.
 */
@AutoConfiguration(afterName = "org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration")
@ConditionalOnProperty(prefix = "app.security", name = "enabled", havingValue = "true", matchIfMissing = true)
public class JwtBlacklistAutoConfiguration {

    /**
     * Nested configurations are registered before the enclosing class's own {@code @Bean}
     * methods, so by the time {@code inMemoryJwtBlacklistService} is evaluated this one has
     * already had its chance to provide a {@link JwtBlacklistService}.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(StringRedisTemplate.class)
    static class RedisBlacklistConfiguration {

        @Bean
        @ConditionalOnBean(StringRedisTemplate.class)
        @ConditionalOnSingleCandidate(StringRedisTemplate.class)
        @ConditionalOnMissingBean(JwtBlacklistService.class)
        public JwtBlacklistService redisJwtBlacklistService(final StringRedisTemplate redisTemplate) {
            return new RedisJwtBlacklistService(redisTemplate);
        }
    }

    @Bean
    @ConditionalOnMissingBean(JwtBlacklistService.class)
    public JwtBlacklistService inMemoryJwtBlacklistService() {
        return new InMemoryJwtBlacklistService();
    }
}
