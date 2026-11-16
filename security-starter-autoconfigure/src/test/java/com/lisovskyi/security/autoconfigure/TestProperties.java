package com.lisovskyi.security.autoconfigure;

import com.lisovskyi.security.autoconfigure.cookie.CookieProperties;
import com.lisovskyi.security.autoconfigure.security.SecurityProperties;
import com.lisovskyi.security.autoconfigure.security.jwt.JwtProperties;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;

import java.util.Map;

/**
 * Builds the record-based properties the same way Spring Boot does, so {@code @DefaultValue}
 * defaults apply (calling a record constructor directly bypasses them).
 */
public final class TestProperties {

    private TestProperties() {
    }

    public static CookieProperties cookie(Map<String, String> overrides) {
        return bind("app.cookie", CookieProperties.class, overrides);
    }

    public static CookieProperties cookie() {
        return cookie(Map.of());
    }

    public static JwtProperties jwt(Map<String, String> overrides) {
        return bind("app.jwt", JwtProperties.class, overrides);
    }

    public static SecurityProperties security(Map<String, String> overrides) {
        return bind("app.security", SecurityProperties.class, overrides);
    }

    public static SecurityProperties security() {
        return security(Map.of());
    }

    private static <T> T bind(String prefix, Class<T> type, Map<String, String> overrides) {
        return new Binder(new MapConfigurationPropertySource(overrides)).bindOrCreate(prefix, type);
    }
}
