package com.lisovskyi.security.autoconfigure.cookie;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.NonNull;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.util.StringUtils;
import org.springframework.web.util.UriComponentsBuilder;

import java.util.Optional;

public class CookieService {

    private final CookieProperties cookieProperties;

    public CookieService(final CookieProperties cookieProperties) {
        this.cookieProperties = cookieProperties;
    }

    @Value("${server.servlet.context-path:}")
    private String contextPath;

    public Optional<String> getAccessTokenCookie(@NonNull final HttpServletRequest request) {
        return getCookieValue(request, cookieProperties.accessTokenName());
    }

    public Optional<String> getRefreshTokenCookie(@NonNull final HttpServletRequest request) {
        return getCookieValue(request, cookieProperties.refreshTokenName());
    }

    public void setAccessTokenCookie(@NonNull final HttpServletResponse response, final String accessToken) {
        String path = buildFullPath(cookieProperties.accessTokenPath());
        buildCookie(
                response,
                cookieProperties.accessTokenName(),
                accessToken,
                cookieProperties.accessTokenMaxAge(),
                path
        );
    }

    public void clearAccessTokenCookie(@NonNull final HttpServletResponse response) {
        final String path = buildFullPath(cookieProperties.accessTokenPath());
        buildCookie(
                response,
                cookieProperties.accessTokenName(),
                "",
                0,
                path
        );
    }

    public void setRefreshTokenCookie(@NonNull final HttpServletResponse response, final String refreshToken) {
        final String fullPath = buildFullPath(cookieProperties.refreshTokenPath());

        buildCookie(
                response,
                cookieProperties.refreshTokenName(),
                refreshToken,
                cookieProperties.refreshTokenMaxAge(),
                fullPath
        );
    }

    public void clearRefreshTokenCookie(@NonNull final HttpServletResponse response) {
        final String fullPath = buildFullPath(cookieProperties.refreshTokenPath());

        buildCookie(
                response,
                cookieProperties.refreshTokenName(),
                "",
                0,
                fullPath
        );
    }

    private void buildCookie(
            @NonNull final HttpServletResponse response,
            @NonNull final String name,
            @NonNull final String value,
            long maxAge,
            @NonNull final String path
    ) {
        ResponseCookie.ResponseCookieBuilder builder = ResponseCookie.from(name, value)
                .httpOnly(true)
                .secure(cookieProperties.secure())
                .sameSite(cookieProperties.sameSite())
                .path(path)
                .maxAge(maxAge);

        if (StringUtils.hasText(cookieProperties.domain())) {
            builder.domain(cookieProperties.domain());
        }

        response.addHeader(HttpHeaders.SET_COOKIE, builder.build().toString());
    }

    private String buildFullPath(String partialPath) {
        return UriComponentsBuilder.fromPath(contextPath)
                .path(partialPath)
                .toUriString();
    }

    private Optional<String> getCookieValue(@NonNull final HttpServletRequest request, final String name) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return Optional.empty();
        }

        for (Cookie cookie : cookies) {
            if (cookie.getName().equals(name)) {
                return Optional.of(cookie.getValue());
            }
        }

        return Optional.empty();
    }
}