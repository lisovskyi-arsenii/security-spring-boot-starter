package com.lisovskyi.security.autoconfigure.cookie;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

@ConfigurationProperties(prefix = "app.cookie")
public record CookieProperties(
        @DefaultValue("access_token") String accessTokenName,
        @DefaultValue("refresh_token") String refreshTokenName,

        @DefaultValue("/") String accessTokenPath,
        @DefaultValue("/auth") String refreshTokenPath,

        @DefaultValue("900") long accessTokenMaxAge, // 15 minutes in seconds
        @DefaultValue("604800") long refreshTokenMaxAge, // 7 days in seconds

        String domain,
        @DefaultValue("Strict") String sameSite,

        @DefaultValue("true") boolean secure,
        @DefaultValue("true") boolean httpOnly,

        // Параметри для CSRF
        @DefaultValue("/") String csrfCookiePath,
        @DefaultValue("XSRF-TOKEN") String csrfCookieName,
        String csrfCookieDomain,
        @DefaultValue("Lax") String csrfSameSite
) {}
