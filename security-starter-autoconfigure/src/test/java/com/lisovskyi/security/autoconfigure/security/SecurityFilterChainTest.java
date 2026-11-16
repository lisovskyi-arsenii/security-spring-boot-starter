package com.lisovskyi.security.autoconfigure.security;

import com.lisovskyi.security.autoconfigure.SecurityAutoConfiguration;
import com.lisovskyi.security.autoconfigure.security.jwt.JwtBlacklistAutoConfiguration;
import com.lisovskyi.security.autoconfigure.security.jwt.JwtBlacklistService;
import com.lisovskyi.security.autoconfigure.security.jwt.JwtService;
import jakarta.servlet.Filter;
import jakarta.servlet.http.Cookie;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.assertj.AssertableWebApplicationContext;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.Map;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Drives the real {@code SecurityFilterChain} through MockMvc, with no {@code @ControllerAdvice}
 * in the application. That is the situation of a consumer who has not written any exception
 * handling, and it is where silent failures (an empty 200 instead of 401/403) show up.
 */
class SecurityFilterChainTest {

    private static final String ACCESS_COOKIE = "access_token";

    private static String privateKey;

    @BeforeAll
    static void generateKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        privateKey = Base64.getEncoder().encodeToString(generator.generateKeyPair().getPrivate().getEncoded());
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebMvc
    static class WebConfig {

        @Bean
        ProbeController probeController() {
            return new ProbeController();
        }

        @Bean
        UserByIdDetailsService userByIdDetailsService() {
            return id -> new SecurityPrincipal() {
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
    }

    @RestController
    static class ProbeController {

        @GetMapping("/api/ping")
        String ping() {
            return "pong";
        }

        @PostMapping("/api/echo")
        String echo() {
            return "echoed";
        }

        @GetMapping("/api/boom")
        String boom() {
            throw new IllegalStateException("controller blew up");
        }

        @PostMapping("/auth/login")
        String login() {
            return "login-page-reached";
        }
    }

    private WebApplicationContextRunner runner(String... extraProperties) {
        return new WebApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(SecurityAutoConfiguration.class, JwtBlacklistAutoConfiguration.class))
                .withUserConfiguration(WebConfig.class)
                .withPropertyValues("app.jwt.private-key=" + privateKey, "app.jwt.issuer=chain-test")
                .withPropertyValues(extraProperties);
    }

    private void withMvc(Consumer<Scenario> test) {
        withMvc(new String[0], test);
    }

    private void withMvc(String[] extraProperties, Consumer<Scenario> test) {
        runner(extraProperties).run(context -> {
            assertThat(context).hasNotFailed();
            test.accept(new Scenario(context));
        });
    }

    private static final class Scenario {
        final MockMvc mvc;
        final JwtService jwtService;
        final JwtBlacklistService blacklist;

        Scenario(AssertableWebApplicationContext context) {
            this.mvc = MockMvcBuilders
                    .webAppContextSetup((WebApplicationContext) context.getSourceApplicationContext())
                    .addFilters(context.getBean("springSecurityFilterChain", Filter.class))
                    .build();
            this.jwtService = context.getBean(JwtService.class);
            this.blacklist = context.getBean(JwtBlacklistService.class);
        }

        String bearer() {
            return "Bearer " + jwtService.generateToken("7", Map.of());
        }

        Cookie accessCookie() {
            return new Cookie(ACCESS_COOKIE, jwtService.generateToken("7", Map.of()));
        }
    }

    // ---- authentication and authorization --------------------------------------------

    @Test
    void protectedPathWithoutCredentialsAnswers401() {
        withMvc(s -> {
            MvcResult result = perform(s, get("/api/ping"));
            assertThat(result.getResponse().getStatus()).isEqualTo(401);
        });
    }

    @Test
    void validBearerTokenReachesTheController() {
        withMvc(s -> {
            MvcResult result = perform(s, get("/api/ping").header("Authorization", s.bearer()));
            assertThat(result.getResponse().getStatus()).isEqualTo(200);
            assertThat(contentOf(result)).isEqualTo("pong");
        });
    }

    @Test
    void blacklistedTokenAnswers401OnAProtectedPath() {
        withMvc(s -> {
            String header = s.bearer();
            s.blacklist.addToBlacklist(header.substring("Bearer ".length()), System.currentTimeMillis() + 60_000);

            MvcResult result = perform(s, get("/api/ping").header("Authorization", header));

            assertThat(result.getResponse().getStatus()).isEqualTo(401);
        });
    }

    @Test
    void blacklistedTokenDoesNotBlockAPublicPath() {
        withMvc(s -> {
            String header = s.bearer();
            s.blacklist.addToBlacklist(header.substring("Bearer ".length()), System.currentTimeMillis() + 60_000);

            MvcResult result = perform(s, post("/auth/login").header("Authorization", header));

            assertThat(result.getResponse().getStatus()).isEqualTo(200);
            assertThat(contentOf(result)).isEqualTo("login-page-reached");
        });
    }

    @Test
    void theJwksEndpointIsPublicAndServesOnlyPublicKeyMaterial() {
        withMvc(s -> {
            MvcResult result = perform(s, get("/.well-known/jwks.json"));

            assertThat(result.getResponse().getStatus()).isEqualTo(200);
            String body = contentOf(result);
            assertThat(body).contains("\"keys\"").contains("\"kty\":\"RSA\"").contains("\"kid\"");
            assertThat(body).doesNotContain("\"d\":").doesNotContain("\"qi\":");
        });
    }

    // ---- CSRF ----------------------------------------------------------------------------

    @Test
    void bearerClientsNeedNoCsrfToken() {
        withMvc(s -> {
            MvcResult result = perform(s, post("/api/echo").header("Authorization", s.bearer()));

            assertThat(result.getResponse().getStatus()).isEqualTo(200);
            assertThat(contentOf(result)).isEqualTo("echoed");
        });
    }

    @Test
    void cookieAuthenticatedWritesWithoutACsrfTokenAreRejectedWith403() {
        withMvc(s -> {
            MvcResult result = perform(s, post("/api/echo").cookie(s.accessCookie()));

            assertThat(result.getResponse().getStatus()).isEqualTo(403);
            assertThat(contentOf(result)).isNotEqualTo("echoed");
        });
    }

    @Test
    void cookieAuthenticatedWritesWithTheCsrfTokenSucceed() {
        withMvc(s -> {
            Cookie access = s.accessCookie();
            MvcResult first = perform(s, get("/api/ping").cookie(access));
            Cookie csrf = first.getResponse().getCookie("XSRF-TOKEN");
            assertThat(csrf).as("the CSRF cookie is issued on a safe request").isNotNull();

            MvcResult result = perform(s, post("/api/echo")
                    .cookie(access, csrf)
                    .header("X-XSRF-TOKEN", csrf.getValue()));

            assertThat(result.getResponse().getStatus()).isEqualTo(200);
            assertThat(contentOf(result)).isEqualTo("echoed");
        });
    }

    @Test
    void publicPathsNeedNeitherCredentialsNorACsrfToken() {
        withMvc(s -> {
            MvcResult result = perform(s, post("/auth/login"));

            assertThat(result.getResponse().getStatus()).isEqualTo(200);
            assertThat(contentOf(result)).isEqualTo("login-page-reached");
        });
    }

    // ---- failures must stay visible ----------------------------------------------------

    @Test
    void anExceptionFromAControllerIsNotSwallowedByTheSecurityFilters() {
        withMvc(s -> assertThatThrownBy(() -> s.mvc.perform(get("/api/boom").header("Authorization", s.bearer())))
                .hasRootCauseInstanceOf(IllegalStateException.class)
                .hasRootCauseMessage("controller blew up"));
    }

    // ---- CORS preflight ------------------------------------------------------------------

    @Test
    void preflightIsAnsweredWithoutCredentialsBecauseCorsRunsBeforeAuthentication() {
        withMvc(s -> {
            MvcResult result = perform(s, preflight("https://anything.example"));

            assertThat(result.getResponse().getStatus()).isEqualTo(200);
            assertThat(result.getResponse().getHeader("Access-Control-Allow-Origin")).isEqualTo("https://anything.example");
            assertThat(result.getResponse().getHeader("Access-Control-Allow-Credentials")).isNull();
        });
    }

    @Test
    void withCredentialsOnlyTheListedOriginIsAllowedAndItIsEchoedBack() {
        String[] props = {"app.security.allow-credentials=true", "app.security.allowed-origins=https://app.example.com"};
        withMvc(props, s -> {
            MvcResult allowed = perform(s, preflight("https://app.example.com"));
            MvcResult denied = perform(s, preflight("https://evil.example.org"));

            assertThat(allowed.getResponse().getStatus()).isEqualTo(200);
            assertThat(allowed.getResponse().getHeader("Access-Control-Allow-Origin")).isEqualTo("https://app.example.com");
            assertThat(allowed.getResponse().getHeader("Access-Control-Allow-Credentials")).isEqualTo("true");
            assertThat(denied.getResponse().getStatus()).isEqualTo(403);
            assertThat(denied.getResponse().getHeader("Access-Control-Allow-Origin")).isNull();
        });
    }

    @Test
    void aSubdomainPatternAllowsMatchingOriginsOnly() {
        String[] props = {"app.security.allow-credentials=true", "app.security.allowed-origins=https://*.example.com"};
        withMvc(props, s -> {
            MvcResult allowed = perform(s, preflight("https://shop.example.com"));
            MvcResult otherDomain = perform(s, preflight("https://example.org"));

            assertThat(allowed.getResponse().getStatus()).isEqualTo(200);
            assertThat(allowed.getResponse().getHeader("Access-Control-Allow-Origin")).isEqualTo("https://shop.example.com");
            assertThat(otherDomain.getResponse().getStatus()).isEqualTo(403);
        });
    }

    @Test
    void credentialsTogetherWithTheDefaultWildcardOriginStopTheApplicationFromStarting() {
        runner("app.security.allow-credentials=true").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).hasStackTraceContaining("allowed-origins");
        });
    }

    @Test
    void aCorsConfigurationSourceBeanDefinedByTheApplicationReplacesTheStartersOne() {
        runner().withBean("corsConfigurationSource", org.springframework.web.cors.CorsConfigurationSource.class, () -> {
            org.springframework.web.cors.CorsConfiguration custom = new org.springframework.web.cors.CorsConfiguration();
            custom.setAllowedOrigins(java.util.List.of("https://custom.example"));
            custom.setAllowedMethods(java.util.List.of("POST"));
            custom.setAllowedHeaders(java.util.List.of("*"));
            org.springframework.web.cors.UrlBasedCorsConfigurationSource source =
                    new org.springframework.web.cors.UrlBasedCorsConfigurationSource();
            source.registerCorsConfiguration("/**", custom);
            return source;
        }).run(context -> {
            assertThat(context).hasNotFailed();
            Scenario s = new Scenario(context);

            MvcResult custom = perform(s, preflight("https://custom.example"));
            MvcResult starterDefault = perform(s, preflight("https://anything.example"));

            assertThat(custom.getResponse().getHeader("Access-Control-Allow-Origin")).isEqualTo("https://custom.example");
            assertThat(starterDefault.getResponse().getStatus()).isEqualTo(403);
        });
    }

    // ---- helpers -------------------------------------------------------------------------

    private static MvcResult perform(Scenario s,
                                     org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder request) {
        try {
            return s.mvc.perform(request).andReturn();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder preflight(String origin) {
        return options("/api/echo")
                .header("Origin", origin)
                .header("Access-Control-Request-Method", "POST")
                .header("Access-Control-Request-Headers", "content-type");
    }

    private static String contentOf(MvcResult result) {
        try {
            return result.getResponse().getContentAsString();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
