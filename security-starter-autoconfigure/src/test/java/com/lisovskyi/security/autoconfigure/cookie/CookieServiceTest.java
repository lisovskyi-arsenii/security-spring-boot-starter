package com.lisovskyi.security.autoconfigure.cookie;

import com.lisovskyi.security.autoconfigure.TestProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.lang.reflect.Field;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class CookieServiceTest {

    private CookieProperties properties;
    private CookieService cookieService;

    @BeforeEach
    void setUp() throws Exception {
        properties = TestProperties.cookie();
        cookieService = new CookieService(properties);

        // @Value("${server.servlet.context-path:}") is only resolved when the bean is created
        // by Spring; outside a Spring context it defaults to "", matching the property's default.
        Field contextPath = CookieService.class.getDeclaredField("contextPath");
        contextPath.setAccessible(true);
        contextPath.set(cookieService, "");
    }

    @Test
    void setAccessTokenCookieWritesASetCookieHeaderWithTheConfiguredName() {
        MockHttpServletResponse response = new MockHttpServletResponse();

        cookieService.setAccessTokenCookie(response, "token-value");

        String header = response.getHeader("Set-Cookie");
        assertThat(header).contains(properties.accessTokenName() + "=token-value");
        assertThat(header).contains("Path=" + properties.accessTokenPath());
        assertThat(header).contains("HttpOnly");
        assertThat(header).contains("Secure");
    }

    @Test
    void clearAccessTokenCookieSetsAnEmptyValueAndZeroMaxAge() {
        MockHttpServletResponse response = new MockHttpServletResponse();

        cookieService.clearAccessTokenCookie(response);

        String header = response.getHeader("Set-Cookie");
        assertThat(header).contains(properties.accessTokenName() + "=");
        assertThat(header).contains("Max-Age=0");
    }

    @Test
    void setRefreshTokenCookieUsesTheRefreshTokenPathAndName() {
        MockHttpServletResponse response = new MockHttpServletResponse();

        cookieService.setRefreshTokenCookie(response, "refresh-value");

        String header = response.getHeader("Set-Cookie");
        assertThat(header).contains(properties.refreshTokenName() + "=refresh-value");
        assertThat(header).contains("Path=" + properties.refreshTokenPath());
    }

    @Test
    void cookiesCarryNoDomainAttributeByDefault() {
        MockHttpServletResponse response = new MockHttpServletResponse();

        cookieService.setAccessTokenCookie(response, "token-value");

        assertThat(response.getHeader("Set-Cookie")).doesNotContain("Domain=");
    }

    @Test
    void configuredDomainIsAppliedWhenSettingAndWhenClearingCookies() throws Exception {
        CookieService withDomain = cookieServiceWith(Map.of("app.cookie.domain", "example.com"));
        MockHttpServletResponse set = new MockHttpServletResponse();
        MockHttpServletResponse cleared = new MockHttpServletResponse();

        withDomain.setAccessTokenCookie(set, "token-value");
        withDomain.setRefreshTokenCookie(set, "refresh-value");
        withDomain.clearAccessTokenCookie(cleared);

        assertThat(set.getHeaders("Set-Cookie")).hasSize(2).allMatch(h -> h.contains("Domain=example.com"));
        // A cookie issued with a Domain can only be removed by a cookie with the same Domain.
        assertThat(cleared.getHeader("Set-Cookie")).contains("Domain=example.com").contains("Max-Age=0");
    }

    @Test
    void authenticationCookiesAreAlwaysHttpOnly() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        cookieServiceWith(Map.of("app.cookie.domain", "example.com")).setRefreshTokenCookie(response, "r");
        cookieService.clearRefreshTokenCookie(response);

        assertThat(response.getHeaders("Set-Cookie")).hasSize(2).allMatch(h -> h.contains("HttpOnly"));
    }

    private static CookieService cookieServiceWith(Map<String, String> overrides) throws Exception {
        CookieService service = new CookieService(TestProperties.cookie(overrides));
        Field contextPath = CookieService.class.getDeclaredField("contextPath");
        contextPath.setAccessible(true);
        contextPath.set(service, "");
        return service;
    }

    @Test
    void getAccessTokenCookieReadsBackAPreviouslySetCookie() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setCookies(new jakarta.servlet.http.Cookie(properties.accessTokenName(), "abc123"));

        Optional<String> value = cookieService.getAccessTokenCookie(request);

        assertThat(value).contains("abc123");
    }

    @Test
    void getAccessTokenCookieIsEmptyWhenNoCookiesArePresent() {
        MockHttpServletRequest request = new MockHttpServletRequest();

        assertThat(cookieService.getAccessTokenCookie(request)).isEmpty();
    }

    @Test
    void getRefreshTokenCookieIsEmptyWhenOnlyAnUnrelatedCookieIsPresent() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setCookies(new jakarta.servlet.http.Cookie("some_other_cookie", "value"));

        assertThat(cookieService.getRefreshTokenCookie(request)).isEmpty();
    }
}
