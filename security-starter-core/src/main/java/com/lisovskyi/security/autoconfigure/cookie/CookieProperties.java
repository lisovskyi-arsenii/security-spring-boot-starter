package com.lisovskyi.security.autoconfigure.cookie;

import jakarta.validation.constraints.Pattern;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "app.cookie")
public record CookieProperties(
        @DefaultValue("access_token") String accessTokenName,
        @DefaultValue("refresh_token") String refreshTokenName,

        @DefaultValue("/") String accessTokenPath,
        @DefaultValue("/auth") String refreshTokenPath,

        @DefaultValue("900") long accessTokenMaxAge, // 15 minutes in seconds
        @DefaultValue("604800") long refreshTokenMaxAge, // 7 days in seconds

        String domain,
        @DefaultValue("Strict") @Pattern(regexp = SAME_SITE_PATTERN, message = SAME_SITE_MESSAGE) String sameSite,

        @DefaultValue("true") boolean secure,

        // Параметри для CSRF
        @DefaultValue("/") String csrfCookiePath,
        @DefaultValue("XSRF-TOKEN") String csrfCookieName,
        String csrfCookieDomain,
        @DefaultValue("Lax") @Pattern(regexp = SAME_SITE_PATTERN, message = SAME_SITE_MESSAGE) String csrfSameSite
) {

    private static final String SAME_SITE_PATTERN = "(?i)Strict|Lax|None";
    private static final String SAME_SITE_MESSAGE = "must be one of: Strict, Lax, None";
}
