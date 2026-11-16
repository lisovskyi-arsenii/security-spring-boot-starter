package com.lisovskyi.security.autoconfigure;

import com.lisovskyi.security.autoconfigure.cookie.CookieProperties;
import com.lisovskyi.security.autoconfigure.cookie.CsrfCookieFilter;
import com.lisovskyi.security.autoconfigure.security.DefaultSecurityAutoConfiguration;
import com.lisovskyi.security.autoconfigure.security.SecurityProperties;
import com.lisovskyi.security.autoconfigure.security.UserByIdDetailsService;
import com.lisovskyi.security.autoconfigure.security.jwt.*;
import com.lisovskyi.security.autoconfigure.cookie.CookieService;
import jakarta.servlet.Filter;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfigureAfter;
import org.springframework.boot.autoconfigure.condition.*;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.web.servlet.HandlerExceptionResolver;

/**
 * {@code @AutoConfigureAfter(name = ...DataRedisAutoConfiguration)}: this class is
 * a plain {@code @Configuration} (registered via
 * {@code AutoConfiguration.imports}, not annotated {@code @AutoConfiguration}),
 * so without an explicit ordering constraint its {@code @Bean} methods can be
 * evaluated before Spring Boot's own redis autoconfiguration runs. When that
 * happens, {@code redisJwtBlacklistService}'s {@code @ConditionalOnBean(StringRedisTemplate.class)}
 * sees no candidate yet - even though {@code DataRedisAutoConfiguration} goes on
 * to create one moments later - and the app silently falls back to
 * {@link com.lisovskyi.security.autoconfigure.security.jwt.InMemoryJwtBlacklistService}
 * with a live Redis instance sitting right there unused. The class is referenced by
 * <em>name</em> so this configuration still loads when Redis is not on the classpath.
 *
 * <p>Redis is an optional dependency: everything that touches Redis types lives in the nested
 * {@link RedisBlacklistConfiguration}, which is skipped entirely when Redis is absent.
 */
@Configuration
@EnableConfigurationProperties({CookieProperties.class, JwtProperties.class, SecurityProperties.class})
@Import({DefaultSecurityAutoConfiguration.class})
@ConditionalOnProperty(prefix = "app.security", name = "enabled", havingValue = "true", matchIfMissing = true)
@AutoConfigureAfter(name = "org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration")
public class SecurityAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public JwtService jwtService(final JwtProperties jwtProperties) {
        return new JwtService(jwtProperties);
    }

    /**
     * Only a service that holds a private key has keys worth publishing; in public-key and
     * JWKS-URI modes there is nothing to serve. The condition has to sit on this method:
     * a condition on the {@code JwksController} class is ignored for {@code @Bean} methods.
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "app.jwt", name = "private-key")
    public JwksController jwksController(final JwtService jwtService) {
        return new JwksController(jwtService);
    }

    @Bean
    @ConditionalOnMissingBean
    public OpaqueTokenService opaqueTokenService() {
        return new OpaqueTokenService();
    }

    @Bean
    @ConditionalOnMissingBean
    public CookieService cookieService(final CookieProperties cookieProperties) {
        return new CookieService(cookieProperties);
    }

    /**
     * Nested configurations are registered before the enclosing class's own {@code @Bean}
     * methods, so by the time {@code inMemoryJwtBlacklistService} is evaluated this one has
     * already had its chance to provide a {@link JwtBlacklistService}.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(StringRedisTemplate.class)
    static class RedisBlacklistConfiguration {

        @Bean
        @ConditionalOnBean(StringRedisTemplate.class)
        @ConditionalOnSingleCandidate(StringRedisTemplate.class)
        @ConditionalOnMissingBean(JwtBlacklistService.class)
        public JwtBlacklistService redisJwtBlacklistService(final StringRedisTemplate redisTemplate) {
            return new RedisJwtBlacklistService(redisTemplate);
        }
    }

    @Bean
    @ConditionalOnMissingBean(JwtBlacklistService.class)
    public JwtBlacklistService inMemoryJwtBlacklistService() {
        return new InMemoryJwtBlacklistService();
    }

    /**
     * {@code UserByIdDetailsService} is a required dependency on purpose: without it no request
     * could ever be authenticated, so the application must refuse to start (Spring reports the
     * missing bean) rather than run with JWT authentication silently switched off.
     */
    @Bean
    @ConditionalOnMissingBean
    public JwtAuthFilter jwtAuthFilter(
            final JwtService jwtService,
            final CookieService cookieService,
            final UserByIdDetailsService userDetailsService,
            final JwtBlacklistService jwtBlacklistService,
            @Qualifier("handlerExceptionResolver") final HandlerExceptionResolver handlerExceptionResolver
    ) {
        return new JwtAuthFilter(jwtService, cookieService, userDetailsService, jwtBlacklistService, handlerExceptionResolver);
    }

    @Bean
    @ConditionalOnMissingBean
    public CsrfCookieFilter csrfCookieFilter() {
        return new CsrfCookieFilter();
    }

    /**
     * Spring Boot registers every {@code Filter} bean with the servlet container as well. These
     * two already run inside the Spring Security chain, so a second, container-level registration
     * would run them on requests the chain never covers (for instance paths handled by another
     * {@code SecurityFilterChain}). A disabled registration tells Boot to leave them out.
     */
    @Bean
    public FilterRegistrationBean<JwtAuthFilter> jwtAuthFilterRegistration(final JwtAuthFilter jwtAuthFilter) {
        return notRegisteredWithTheServletContainer(jwtAuthFilter);
    }

    @Bean
    public FilterRegistrationBean<CsrfCookieFilter> csrfCookieFilterRegistration(final CsrfCookieFilter csrfCookieFilter) {
        return notRegisteredWithTheServletContainer(csrfCookieFilter);
    }

    private static <T extends Filter> FilterRegistrationBean<T> notRegisteredWithTheServletContainer(final T filter) {
        FilterRegistrationBean<T> registration = new FilterRegistrationBean<>(filter);
        registration.setEnabled(false);
        return registration;
    }
}
