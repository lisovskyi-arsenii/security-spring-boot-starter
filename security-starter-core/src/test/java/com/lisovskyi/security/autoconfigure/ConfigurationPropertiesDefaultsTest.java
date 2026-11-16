package com.lisovskyi.security.autoconfigure;

import com.lisovskyi.security.autoconfigure.cookie.CookieProperties;
import com.lisovskyi.security.autoconfigure.security.jwt.JwtProperties;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The records get their defaults from {@code @DefaultValue}, which only applies when Spring Boot
 * binds them, so these tests bind through the real {@link Binder}.
 */
class ConfigurationPropertiesDefaultsTest {

    private static <T> T bind(String prefix, Class<T> type, Map<String, String> source) {
        return new Binder(new MapConfigurationPropertySource(source)).bindOrCreate(prefix, type);
    }

    @Test
    void cookieDefaultsAreSecure() {
        CookieProperties cookie = bind("app.cookie", CookieProperties.class, Map.of());

        assertThat(cookie.accessTokenName()).isEqualTo("access_token");
        assertThat(cookie.refreshTokenName()).isEqualTo("refresh_token");
        assertThat(cookie.accessTokenPath()).isEqualTo("/");
        assertThat(cookie.refreshTokenPath()).isEqualTo("/auth");
        assertThat(cookie.accessTokenMaxAge()).isEqualTo(900);
        assertThat(cookie.refreshTokenMaxAge()).isEqualTo(604_800);
        assertThat(cookie.sameSite()).isEqualTo("Strict");
        assertThat(cookie.secure()).isTrue();
        assertThat(cookie.domain()).isNull();
    }

    @Test
    void csrfCookieDefaults() {
        CookieProperties cookie = bind("app.cookie", CookieProperties.class, Map.of());

        assertThat(cookie.csrfCookieName()).isEqualTo("XSRF-TOKEN");
        assertThat(cookie.csrfCookiePath()).isEqualTo("/");
        assertThat(cookie.csrfSameSite()).isEqualTo("Lax");
        assertThat(cookie.csrfCookieDomain()).isNull();
    }

    @Test
    void cookieValuesCanBeOverridden() {
        CookieProperties cookie = bind("app.cookie", CookieProperties.class, Map.of(
                "app.cookie.domain", "example.com",
                "app.cookie.secure", "false",
                "app.cookie.same-site", "Lax",
                "app.cookie.access-token-max-age", "60"));

        assertThat(cookie.domain()).isEqualTo("example.com");
        assertThat(cookie.secure()).isFalse();
        assertThat(cookie.sameSite()).isEqualTo("Lax");
        assertThat(cookie.accessTokenMaxAge()).isEqualTo(60);
    }

    @Test
    void jwtDefaults() {
        JwtProperties jwt = bind("app.jwt", JwtProperties.class, Map.of());

        assertThat(jwt.accessTokenExpiration()).isEqualTo(900_000);
        assertThat(jwt.refreshTokenExpiration()).isEqualTo(604_800_000);
        assertThat(jwt.issuer()).isEqualTo("lisovskyi-security-service");
        assertThat(jwt.privateKey()).isNull();
        assertThat(jwt.publicKey()).isNull();
        assertThat(jwt.jwksUri()).isNull();
    }

    @Test
    void jwtValuesCanBeOverridden() {
        JwtProperties jwt = bind("app.jwt", JwtProperties.class, Map.of(
                "app.jwt.jwks-uri", "https://idp.example.com/jwks.json",
                "app.jwt.issuer", "https://idp.example.com",
                "app.jwt.access-token-expiration", "1000"));

        assertThat(jwt.jwksUri()).isEqualTo("https://idp.example.com/jwks.json");
        assertThat(jwt.issuer()).isEqualTo("https://idp.example.com");
        assertThat(jwt.accessTokenExpiration()).isEqualTo(1000);
    }
}
