package com.lisovskyi.security.autoconfigure.security.jwt;

import com.lisovskyi.security.autoconfigure.TestProperties;
import com.lisovskyi.security.autoconfigure.cookie.CookieService;
import com.lisovskyi.security.autoconfigure.security.SecurityPrincipal;
import com.lisovskyi.security.autoconfigure.security.UserByIdDetailsService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.web.servlet.HandlerExceptionResolver;
import org.springframework.web.servlet.ModelAndView;

import java.security.KeyPairGenerator;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtAuthFilterTest {

    private static final String ISSUER = "filter-test";

    private static String privateKey;

    private JwtService jwtService;
    private InMemoryJwtBlacklistService blacklist;
    private final List<Exception> resolved = new ArrayList<>();
    private MockHttpServletRequest request;
    private MockHttpServletResponse response;

    @BeforeAll
    static void generateKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        privateKey = Base64.getEncoder().encodeToString(generator.generateKeyPair().getPrivate().getEncoded());
    }

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        resolved.clear();
        jwtService = new JwtService(TestProperties.jwt(Map.of(
                "app.jwt.private-key", privateKey,
                "app.jwt.issuer", ISSUER)));
        blacklist = new InMemoryJwtBlacklistService();
        request = new MockHttpServletRequest("GET", "/api/things");
        response = new MockHttpServletResponse();
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    // ---- helpers -------------------------------------------------------------

    private JwtAuthFilter filter(UserByIdDetailsService users, JwtBlacklistService blacklistService,
                                 HandlerExceptionResolver resolver) {
        return new JwtAuthFilter(jwtService, new CookieService(TestProperties.cookie()), users,
                blacklistService, resolver);
    }

    private JwtAuthFilter filter() {
        return filter(id -> principal(id), blacklist, handlingResolver());
    }

    /** A resolver that handles (and records) every exception, like a catch-all @ControllerAdvice. */
    private HandlerExceptionResolver handlingResolver() {
        return (req, res, handler, ex) -> {
            resolved.add(ex);
            return new ModelAndView();
        };
    }

    /** A resolver that handles nothing - what happens when no @ControllerAdvice matches. */
    private static HandlerExceptionResolver unhandlingResolver() {
        return (req, res, handler, ex) -> null;
    }

    private static SecurityPrincipal principal(Long id) {
        return new SecurityPrincipal() {
            @Override
            public Long getId() {
                return id;
            }

            @Override
            public String getRole() {
                return "USER";
            }

            @Override
            public String getPassword() {
                return null;
            }

            @Override
            public @NonNull String getUsername() {
                return "user-" + id;
            }
        };
    }

    private String validToken() {
        return jwtService.generateToken("7", Map.of());
    }

    private static FilterChain throwingChain(Exception toThrow) {
        return (req, res) -> {
            if (toThrow instanceof ServletException se) {
                throw se;
            }
            throw (RuntimeException) toThrow;
        };
    }

    // ---- the chain must run outside the auth error handling --------------------

    @Test
    void noToken_continuesTheChainWithoutAuthentication() throws Exception {
        AtomicReference<Authentication> seen = new AtomicReference<>();
        boolean[] called = {false};

        filter().doFilter(request, response, (req, res) -> {
            called[0] = true;
            seen.set(SecurityContextHolder.getContext().getAuthentication());
        });

        assertThat(called[0]).isTrue();
        assertThat(seen.get()).isNull();
    }

    @Test
    void noToken_downstreamFailureIsNotSwallowedAndNotSentToTheResolver() {
        ServletException boom = new ServletException("Request processing failed: boom in controller");

        assertThatThrownBy(() -> filter().doFilter(request, response, throwingChain(boom)))
                .isSameAs(boom);
        assertThat(resolved).isEmpty();
    }

    @Test
    void invalidToken_continuesTheChainWithoutAuthentication() throws Exception {
        request.addHeader("Authorization", "Bearer not-a-jwt");
        boolean[] called = {false};

        filter().doFilter(request, response, (req, res) -> called[0] = true);

        assertThat(called[0]).isTrue();
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test
    void invalidToken_downstreamFailureIsNotSwallowed() {
        request.addHeader("Authorization", "Bearer not-a-jwt");
        RuntimeException boom = new IllegalStateException("controller blew up");

        assertThatThrownBy(() -> filter().doFilter(request, response, throwingChain(boom)))
                .isSameAs(boom);
        assertThat(resolved).isEmpty();
    }

    @Test
    void validToken_downstreamFailureIsNotSwallowedAndNotSentToTheResolver() {
        request.addHeader("Authorization", "Bearer " + validToken());
        RuntimeException boom = new IllegalStateException("controller blew up");

        assertThatThrownBy(() -> filter().doFilter(request, response, throwingChain(boom)))
                .isSameAs(boom);
        assertThat(resolved).isEmpty();
    }

    // ---- authentication ---------------------------------------------------------

    @Test
    void validBearerToken_authenticatesThePrincipalForTheRestOfTheChain() throws Exception {
        request.addHeader("Authorization", "Bearer " + validToken());
        AtomicReference<Authentication> seen = new AtomicReference<>();

        filter().doFilter(request, response,
                (req, res) -> seen.set(SecurityContextHolder.getContext().getAuthentication()));

        assertThat(seen.get()).isNotNull();
        assertThat(((SecurityPrincipal) seen.get().getPrincipal()).getId()).isEqualTo(7L);
        assertThat(seen.get().getDetails()).isInstanceOf(JwtAuthenticationDetails.class);
    }

    @Test
    void validCookieToken_isUsedWhenThereIsNoAuthorizationHeader() throws Exception {
        request.setCookies(new Cookie(TestProperties.cookie().accessTokenName(), validToken()));
        AtomicReference<Authentication> seen = new AtomicReference<>();

        filter().doFilter(request, response,
                (req, res) -> seen.set(SecurityContextHolder.getContext().getAuthentication()));

        assertThat(seen.get()).isNotNull();
    }

    @Test
    void tokenOfAUserThatNoLongerExists_continuesUnauthenticatedWithoutAnError() throws Exception {
        request.addHeader("Authorization", "Bearer " + validToken());
        UserByIdDetailsService missing = id -> {
            throw new UsernameNotFoundException("deleted");
        };
        boolean[] called = {false};

        filter(missing, blacklist, handlingResolver()).doFilter(request, response, (req, res) -> called[0] = true);

        assertThat(called[0]).isTrue();
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        assertThat(resolved).isEmpty();
    }

    // ---- authentication failures ------------------------------------------------

    @Test
    void blacklistedToken_isIgnoredSoPublicPathsKeepWorking() throws Exception {
        String token = validToken();
        blacklist.addToBlacklist(token, System.currentTimeMillis() + 60_000);
        request.addHeader("Authorization", "Bearer " + token);
        boolean[] called = {false};

        filter().doFilter(request, response, (req, res) -> called[0] = true);

        // Not authenticated, but not an error either: whether the endpoint needs a login is
        // decided later by the authorization rules (401 on protected paths).
        assertThat(called[0]).isTrue();
        assertThat(resolved).isEmpty();
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test
    void authenticationFailureNobodyHandles_isRethrownInsteadOfAnEmptyOk() {
        // e.g. Redis is down and no @ControllerAdvice matches: returning 200 with an empty
        // body would hide a real failure, so the filter must surface it.
        JwtBlacklistService brokenBlacklist = new JwtBlacklistService() {
            @Override
            public void addToBlacklist(String jwt, long expirationTimeInMillis) {
            }

            @Override
            public boolean isBlacklisted(String jwt) {
                throw new IllegalStateException("redis is down");
            }

            @Override
            public void removeFromBlacklist(String jwt) {
            }

            @Override
            public void clearBlacklist() {
            }
        };
        request.addHeader("Authorization", "Bearer " + validToken());

        assertThatThrownBy(() -> filter(id -> principal(id), brokenBlacklist, unhandlingResolver())
                .doFilter(request, response, (req, res) -> {
                }))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("redis is down");
    }

    @ParameterizedTest
    @EnumSource(AccountFlag.class)
    void aPrincipalWithAFailedAccountCheckIsNotAuthenticated(AccountFlag failed) throws Exception {
        request.addHeader("Authorization", "Bearer " + jwtService.generateToken("7", Map.of()));

        filter(id -> principalFailing(failed), blacklist, handlingResolver())
                .doFilter(request, response, (req, res) -> { });

        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        assertThat(resolved).isEmpty();
    }

    enum AccountFlag {DISABLED, LOCKED, EXPIRED, CREDENTIALS_EXPIRED}

    private static SecurityPrincipal principalFailing(AccountFlag failed) {
        return new SecurityPrincipal() {
            @Override
            public Long getId() {
                return 7L;
            }

            @Override
            public String getRole() {
                return "USER";
            }

            @Override
            public String getPassword() {
                return null;
            }

            @Override
            public @NonNull String getUsername() {
                return "user";
            }

            @Override
            public boolean isEnabled() {
                return failed != AccountFlag.DISABLED;
            }

            @Override
            public boolean isAccountNonLocked() {
                return failed != AccountFlag.LOCKED;
            }

            @Override
            public boolean isAccountNonExpired() {
                return failed != AccountFlag.EXPIRED;
            }

            @Override
            public boolean isCredentialsNonExpired() {
                return failed != AccountFlag.CREDENTIALS_EXPIRED;
            }
        };
    }
}
