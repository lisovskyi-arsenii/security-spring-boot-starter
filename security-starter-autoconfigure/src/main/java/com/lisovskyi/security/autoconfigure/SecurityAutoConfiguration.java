package com.lisovskyi.security.autoconfigure;

import com.lisovskyi.security.autoconfigure.cookie.CookieProperties;
import com.lisovskyi.security.autoconfigure.cookie.CsrfCookieFilter;
import com.lisovskyi.security.autoconfigure.security.DefaultSecurityAutoConfiguration;
import com.lisovskyi.security.autoconfigure.security.SecurityMdcFilter;
import com.lisovskyi.security.autoconfigure.security.SecurityProperties;
import com.lisovskyi.security.autoconfigure.security.UserByIdDetailsService;
import com.lisovskyi.security.autoconfigure.security.jwt.*;
import com.lisovskyi.security.autoconfigure.cookie.CookieService;
import jakarta.servlet.Filter;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.*;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.web.servlet.HandlerExceptionResolver;

/**
 * Redis/in-memory {@code JwtBlacklistService} selection lives in
 * {@link JwtBlacklistAutoConfiguration}, not here - see its Javadoc for why that split matters
 * for ordering, and for how Redis stays an optional dependency.
 */
@Configuration
@EnableConfigurationProperties({CookieProperties.class, JwtProperties.class, SecurityProperties.class})
@Import({DefaultSecurityAutoConfiguration.class})
@ConditionalOnProperty(prefix = "app.security", name = "enabled", havingValue = "true", matchIfMissing = true)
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
    @ConditionalOnProperty("app.jwt.private-key")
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
            @Qualifier("handlerExceptionResolver") final HandlerExceptionResolver handlerExceptionResolver,
            final SecurityProperties securityProperties
    ) {
        return new JwtAuthFilter(
                jwtService, cookieService, userDetailsService, jwtBlacklistService, handlerExceptionResolver,
                securityProperties.rolesFromClaims());
    }

    @Bean
    @ConditionalOnMissingBean
    public CsrfCookieFilter csrfCookieFilter() {
        return new CsrfCookieFilter();
    }

    @Bean
    @ConditionalOnMissingBean
    public SecurityMdcFilter securityMdcFilter() {
        return new SecurityMdcFilter();
    }

    /**
     * Spring Boot registers every {@code Filter} bean with the servlet container as well. These
     * three already run inside the Spring Security chain, so a second, container-level registration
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

    @Bean
    public FilterRegistrationBean<SecurityMdcFilter> securityMdcFilterRegistration(final SecurityMdcFilter securityMdcFilter) {
        return notRegisteredWithTheServletContainer(securityMdcFilter);
    }

    private static <T extends Filter> FilterRegistrationBean<T> notRegisteredWithTheServletContainer(final T filter) {
        FilterRegistrationBean<T> registration = new FilterRegistrationBean<>(filter);
        registration.setEnabled(false);
        return registration;
    }
}
