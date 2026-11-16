package com.lisovskyi.security.autoconfigure.security;

import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SecurityMdcFilterTest {

    private final SecurityMdcFilter filter = new SecurityMdcFilter();
    private final MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/things");
    private final MockHttpServletResponse response = new MockHttpServletResponse();

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        MDC.clear();
    }

    @Test
    void clientIpComesFromTheConnectionNotFromAClientControlledHeader() throws Exception {
        request.setRemoteAddr("10.0.0.5");
        request.addHeader("X-Forwarded-For", "6.6.6.6, 7.7.7.7");
        AtomicReference<String> seen = new AtomicReference<>();

        filter.doFilter(request, response, (req, res) -> seen.set(MDC.get("clientIp")));

        assertThat(seen.get()).isEqualTo("10.0.0.5");
    }

    @Test
    void aForgedHeaderCannotInjectLineBreaksIntoTheLogContext() throws Exception {
        request.setRemoteAddr("10.0.0.5");
        request.addHeader("X-Forwarded-For", "1.1.1.1\nFAKE LOG LINE");
        AtomicReference<String> seen = new AtomicReference<>();

        filter.doFilter(request, response, (req, res) -> seen.set(MDC.get("clientIp")));

        assertThat(seen.get()).doesNotContain("\n").doesNotContain("FAKE");
    }

    @Test
    void userIdIsAddedForAnAuthenticatedPrincipal() throws Exception {
        SecurityPrincipal principal = new SecurityPrincipal() {
            @Override
            public Long getId() {
                return 42L;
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
        };
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
        AtomicReference<String> seen = new AtomicReference<>();

        filter.doFilter(request, response, (req, res) -> seen.set(MDC.get("userId")));

        assertThat(seen.get()).isEqualTo("42");
    }

    @Test
    void mdcIsClearedAfterTheRequest() throws Exception {
        filter.doFilter(request, response, (req, res) -> { });

        assertThat(MDC.get("clientIp")).isNull();
        assertThat(MDC.get("userId")).isNull();
    }

    @Test
    void mdcIsClearedEvenWhenTheChainFails() {
        assertThatThrownBy(() -> filter.doFilter(request, response, (req, res) -> {
            throw new IllegalStateException("boom");
        })).isInstanceOf(IllegalStateException.class);

        assertThat(MDC.get("clientIp")).isNull();
    }
}
