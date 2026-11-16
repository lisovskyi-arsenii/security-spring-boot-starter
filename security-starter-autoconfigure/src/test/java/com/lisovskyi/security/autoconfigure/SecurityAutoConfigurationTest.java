package com.lisovskyi.security.autoconfigure;

import com.lisovskyi.security.autoconfigure.cookie.CsrfCookieFilter;
import com.lisovskyi.security.autoconfigure.security.SecurityMdcFilter;
import com.lisovskyi.security.autoconfigure.security.UserByIdDetailsService;
import com.lisovskyi.security.autoconfigure.security.jwt.InMemoryJwtBlacklistService;
import com.lisovskyi.security.autoconfigure.security.jwt.JwtAuthFilter;
import com.lisovskyi.security.autoconfigure.security.jwt.JwksController;
import com.lisovskyi.security.autoconfigure.security.jwt.JwtBlacklistAutoConfiguration;
import com.lisovskyi.security.autoconfigure.security.jwt.JwtBlacklistService;
import com.lisovskyi.security.autoconfigure.security.jwt.RedisJwtBlacklistService;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.boot.web.servlet.ServletContextInitializer;
import org.springframework.boot.web.servlet.ServletContextInitializerBeans;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.web.servlet.HandlerExceptionResolver;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Wiring-level checks: which beans exist under which conditions. These guard the conditions
 * that unit tests cannot see, e.g. an annotation that compiles but never takes effect.
 */
class SecurityAutoConfigurationTest {

    private static String privateKey;
    private static String publicKey;

    @BeforeAll
    static void generateKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        privateKey = Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded());
        publicKey = Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
    }

    private WebApplicationContextRunner runnerWithoutUserService() {
        return new WebApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(SecurityAutoConfiguration.class, JwtBlacklistAutoConfiguration.class))
                .withBean("handlerExceptionResolver", HandlerExceptionResolver.class,
                        () -> (request, response, handler, ex) -> null);
    }

    private WebApplicationContextRunner runner() {
        return runnerWithoutUserService()
                .withBean(UserByIdDetailsService.class, () -> id -> null);
    }

    // ---- UserByIdDetailsService is mandatory ----------------------------------------

    @Test
    void refusesToStartWithoutAUserByIdDetailsService() {
        runnerWithoutUserService().withPropertyValues("app.jwt.public-key=" + publicKey)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasStackTraceContaining("UserByIdDetailsService");
                });
    }

    @Test
    void createsTheJwtAuthFilterWhenAUserByIdDetailsServiceExists() {
        runner().withPropertyValues("app.jwt.public-key=" + publicKey)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasSingleBean(JwtAuthFilter.class);
                });
    }

    /** A template that never touches a real server, so no Redis instance is needed. */
    private static StringRedisTemplate offlineRedisTemplate() {
        return new StringRedisTemplate() {
            @Override
            public void afterPropertiesSet() {
                // no connection factory in this test
            }
        };
    }

    // ---- JWKS endpoint ------------------------------------------------------------

    @Test
    void jwksEndpointIsPublishedWhenTheServiceHoldsAPrivateKey() {
        runner().withPropertyValues("app.jwt.private-key=" + privateKey)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasSingleBean(JwksController.class);
                });
    }

    @Test
    void jwksEndpointIsNotPublishedInPublicKeyMode() {
        runner().withPropertyValues("app.jwt.public-key=" + publicKey)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).doesNotHaveBean(JwksController.class);
                });
    }

    @Test
    void jwksEndpointIsNotPublishedInJwksUriMode() {
        runner().withPropertyValues("app.jwt.jwks-uri=http://localhost:1/jwks.json")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).doesNotHaveBean(JwksController.class);
                });
    }

    // ---- blacklist: Redis is optional ---------------------------------------------

    @Test
    void usesTheInMemoryBlacklistWhenThereIsNoRedisTemplate() {
        runner().withPropertyValues("app.jwt.public-key=" + publicKey)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context.getBean(JwtBlacklistService.class))
                            .isInstanceOf(InMemoryJwtBlacklistService.class);
                });
    }

    @Test
    void usesTheRedisBlacklistWhenARedisTemplateIsPresent() {
        runner().withPropertyValues("app.jwt.public-key=" + publicKey)
                .withBean(StringRedisTemplate.class, SecurityAutoConfigurationTest::offlineRedisTemplate)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context.getBean(JwtBlacklistService.class))
                            .isInstanceOf(RedisJwtBlacklistService.class);
                });
    }

    @Test
    void startsWithoutRedisOnTheClasspathAndFallsBackToTheInMemoryBlacklist() {
        runner().withPropertyValues("app.jwt.public-key=" + publicKey)
                .withClassLoader(new FilteredClassLoader("org.springframework.data.redis"))
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context.getBean(JwtBlacklistService.class))
                            .isInstanceOf(InMemoryJwtBlacklistService.class);
                });
    }

    @Test
    void aUserDefinedBlacklistAlwaysWins() {
        JwtBlacklistService custom = new InMemoryJwtBlacklistService();

        runner().withPropertyValues("app.jwt.public-key=" + publicKey)
                .withBean(StringRedisTemplate.class, SecurityAutoConfigurationTest::offlineRedisTemplate)
                .withBean("customBlacklist", JwtBlacklistService.class, () -> custom)
                .run(context -> assertThat(context.getBean(JwtBlacklistService.class)).isSameAs(custom));
    }

    // ---- filters live in the security chain only -----------------------------------------

    @Test
    void ourFiltersAreNotAlsoRegisteredWithTheServletContainer() {
        runner().withPropertyValues("app.jwt.public-key=" + publicKey)
                .run(context -> {
                    assertThat(context).hasNotFailed();

                    // This is the list Spring Boot turns into servlet filters at startup.
                    List<FilterRegistrationBean<?>> enabledForTheContainer = new ArrayList<>();
                    for (ServletContextInitializer initializer :
                            new ServletContextInitializerBeans(context.getSourceApplicationContext().getBeanFactory())) {
                        if (initializer instanceof FilterRegistrationBean<?> registration && registration.isEnabled()) {
                            enabledForTheContainer.add(registration);
                        }
                    }

                    List<Class<?>> filterTypes = enabledForTheContainer.stream()
                            .<Class<?>>map(registration -> registration.getFilter().getClass())
                            .toList();
                    assertThat(filterTypes).doesNotContain(JwtAuthFilter.class, CsrfCookieFilter.class, SecurityMdcFilter.class);
                });
    }

    // ---- switch ---------------------------------------------------------------------

    @Test
    void theWholeStarterBacksOffWhenDisabled() {
        runner().withPropertyValues("app.security.enabled=false", "app.jwt.public-key=" + publicKey)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).doesNotHaveBean(JwtBlacklistService.class);
                });
    }
}
