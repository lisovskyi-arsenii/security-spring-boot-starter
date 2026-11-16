package com.lisovskyi.security.autoconfigure.security;

import com.lisovskyi.security.autoconfigure.cookie.CookieProperties;
import com.lisovskyi.security.autoconfigure.cookie.CsrfCookieFilter;
import com.lisovskyi.security.autoconfigure.security.jwt.JwtAuthFilter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.NonNull;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.context.annotation.Bean;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import org.springframework.web.servlet.HandlerExceptionResolver;

import java.io.IOException;
import java.util.List;

@AutoConfiguration
@EnableWebSecurity
@EnableMethodSecurity
public class DefaultSecurityAutoConfiguration {

    private final SecurityProperties securityProperties;
    private final JwtAuthFilter jwtAuthFilter;
    private final CsrfCookieFilter csrfCookieFilter;
    private final SecurityMdcFilter securityMdcFilter;
    private final List<SecurityFilterChainCustomizer> chainCustomizers;

    private final HandlerExceptionResolver handlerExceptionResolver;
    private final CookieProperties cookieProperties;

    public DefaultSecurityAutoConfiguration(
            final SecurityProperties securityProperties,
            final ObjectProvider<JwtAuthFilter> jwtAuthFilterProvider,
            final ObjectProvider<CsrfCookieFilter> csrfCookieFilterProvider,
            final ObjectProvider<SecurityMdcFilter> securityMdcFilterProvider,
            @Qualifier("handlerExceptionResolver") HandlerExceptionResolver handlerExceptionResolver,
            final List<SecurityFilterChainCustomizer> chainCustomizers,
            final CookieProperties cookieProperties) {
        this.securityProperties = securityProperties;
        this.jwtAuthFilter = jwtAuthFilterProvider.getIfAvailable();
        this.csrfCookieFilter = csrfCookieFilterProvider.getIfAvailable();
        this.securityMdcFilter = securityMdcFilterProvider.getIfAvailable();
        this.handlerExceptionResolver = handlerExceptionResolver;
        this.chainCustomizers = chainCustomizers != null ? chainCustomizers : List.of();
        this.cookieProperties = cookieProperties;
    }

    @Bean
    @ConditionalOnMissingBean(SecurityFilterChain.class)
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .headers(headers -> headers
                        .frameOptions(HeadersConfigurer.FrameOptionsConfig::deny)
                        .contentSecurityPolicy(csp -> csp.policyDirectives("default-src 'self'"))
                        .httpStrictTransportSecurity(hsts -> hsts.includeSubDomains(true).maxAgeInSeconds(31536000))
                )
                .csrf(csrf -> csrf
                        .ignoringRequestMatchers(securityProperties.publicPaths().toArray(String[]::new))
                        .ignoringRequestMatchers(request -> {
                            String header = request.getHeader("Authorization");
                            return header != null && header.startsWith("Bearer ");
                        })
                        .csrfTokenRepository(nonDeletingCsrfTokenRepository())
                        .csrfTokenRequestHandler(new SpaCsrfTokenRequestHandler())
                )
                .cors(Customizer.withDefaults())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .exceptionHandling(exc -> exc
                        .authenticationEntryPoint((request, response, authException) ->
                                resolveOrSendStatus(request, response, authException, HttpServletResponse.SC_UNAUTHORIZED))
                        .accessDeniedHandler((request, response, accessDeniedException) ->
                                resolveOrSendStatus(request, response, accessDeniedException, HttpServletResponse.SC_FORBIDDEN))
                )
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(securityProperties.publicPaths().toArray(String[]::new)).permitAll()
                        .anyRequest().authenticated()
                );

        for (SecurityFilterChainCustomizer customizer : chainCustomizers) {
            customizer.customize(http);
        }

        // A customizer may raise sessionCreationPolicy above STATELESS for its own
        // reasons (e.g. oauth2Login() needs a session-backed AuthorizationRequestRepository
        // for the redirect round-trip) - that alone makes Spring Security default the
        // SecurityContext itself to HttpSessionSecurityContextRepository for the *whole*
        // chain, not just the OAuth2 endpoints. Pin it back to request-scoped explicitly -
        // this is a different repository interface from OAuth2Login's own authorization-
        // request storage, so it doesn't affect that flow.
        http.securityContext(context -> context.securityContextRepository(new RequestAttributeSecurityContextRepository()));

        if (jwtAuthFilter != null) {
            http.addFilterBefore(
                    jwtAuthFilter,
                    UsernamePasswordAuthenticationFilter.class
            );
            // Positioned relative to JwtAuthFilter, so it only makes sense when that one is in the chain.
            if (securityMdcFilter != null) {
                http.addFilterAfter(
                        securityMdcFilter,
                        JwtAuthFilter.class
                );
            }
        }

        if (csrfCookieFilter != null) {
            http.addFilterAfter(
                    csrfCookieFilter,
                    CsrfFilter.class
            );
        }

        return http.build();
    }

    // Whenever a SecurityFilterChainCustomizer raises sessionCreationPolicy above
    // STATELESS for its own reasons (e.g. oauth2Login() needs a session-backed
    // AuthorizationRequestRepository for the redirect round-trip), SessionManagementFilter
    // stays in the chain and folds CsrfAuthenticationStrategy into the session-management
    // strategy it runs on every request - unconditionally, there's no supported way to
    // opt a chain out of it once csrf() is enabled (verified: neither an explicit
    // sessionAuthenticationStrategy(...) override nor removing SessionManagementConfigurer
    // outright stopped it without breaking something else). On every JWT-cookie-
    // authenticated request - which is every request, since there's no session to
    // remember "already seen" - that strategy treats it as a fresh login and calls
    // saveToken(null, ...) to rotate the CSRF token. Since SessionManagementFilter runs
    // after CsrfFilter/CsrfCookieFilter already wrote this response's real Set-Cookie,
    // "rotate" actually means delete (Max-Age=0), not usefully replace.
    //
    // Fix this at its exact mechanical source instead of fighting the filter chain: a
    // thin CsrfTokenRepository wrapper that ignores saveToken(null, ...) specifically.
    // CsrfCookieFilter already keeps the cookie fresh and valid on every request
    // regardless, so there is nothing this null-token save call ever legitimately needed
    // to do here.
    @SuppressWarnings("java:S3330")
    private CsrfTokenRepository nonDeletingCsrfTokenRepository() {
        CookieCsrfTokenRepository delegate = CookieCsrfTokenRepository.withHttpOnlyFalse();

        delegate.setCookieName(cookieProperties.csrfCookieName());
        delegate.setCookieCustomizer(customizer -> {
            customizer
                    .path(cookieProperties.csrfCookiePath())
                    .sameSite(cookieProperties.csrfSameSite())
                    .secure(cookieProperties.secure());

            if (cookieProperties.csrfCookieDomain() != null && !cookieProperties.csrfCookieDomain().isBlank()) {
                customizer.domain(cookieProperties.csrfCookieDomain());
            }
        });

        return new CsrfTokenRepository() {
            @Override
            public @NonNull CsrfToken generateToken(@NonNull final HttpServletRequest request) {
                return delegate.generateToken(request);
            }

            @Override
            public void saveToken(final CsrfToken token, @NonNull final HttpServletRequest request, @NonNull final HttpServletResponse response) {
                if (token == null) {
                    return;
                }
                delegate.saveToken(token, request, response);
            }

            @Override
            public CsrfToken loadToken(@NonNull final HttpServletRequest request) {
                return delegate.loadToken(request);
            }
        };
    }

    /**
     * Lets the application's own exception handling (e.g. a {@code @ControllerAdvice}) shape the
     * response first, and answers with the plain status code when nothing does.
     *
     * <p>Two ways "nothing handled it" shows up, and both need the fallback: the resolver returns
     * {@code null}, or Spring Security's own MVC resolver rethrows the security exception. The
     * latter exists so that {@code ExceptionTranslationFilter} can deal with it, but this method
     * <em>is</em> that handler, so rethrowing would just escape the filter chain as a 500.
     */
    private void resolveOrSendStatus(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final Exception exception,
            final int fallbackStatus
    ) throws IOException {
        boolean handled;
        try {
            handled = handlerExceptionResolver.resolveException(request, response, null, exception) != null;
        } catch (AccessDeniedException | AuthenticationException rethrownByResolver) {
            handled = false;
        }

        if (!handled) {
            response.sendError(fallbackStatus);
        }
    }

    /**
     * Conditional on the bean <em>name</em>, which is what {@code http.cors(withDefaults())} looks
     * up. A condition on the type would never match in a Spring MVC application: Spring MVC's
     * {@code HandlerMappingIntrospector} is itself a {@link CorsConfigurationSource}, so the type
     * check would always back off and the {@code app.security.*} CORS settings would be ignored.
     */
    @Bean
    @ConditionalOnMissingBean(name = "corsConfigurationSource")
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration corsConfiguration = new CorsConfiguration();
        corsConfiguration.setAllowedOriginPatterns(securityProperties.allowedOrigins());
        corsConfiguration.setAllowedMethods(securityProperties.allowedMethods());
        corsConfiguration.setAllowedHeaders(securityProperties.allowedHeaders());
        corsConfiguration.setAllowCredentials(securityProperties.allowCredentials());

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", corsConfiguration);
        return source;
    }

    @Bean
    @ConditionalOnMissingBean
    public PasswordEncoder passwordEncoder() {
        var argon = securityProperties.argon();
        return new Argon2PasswordEncoder(
                argon.saltLength(),
                argon.hashLength(),
                argon.parallelism(),
                argon.memory(),
                argon.iterations()
        );
    }

    @Bean
    @ConditionalOnMissingBean
    public AuthenticationManager authenticationManager(final AuthenticationConfiguration config) {
        return config.getAuthenticationManager();
    }

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnBean(UserDetailsService.class)
    public AuthenticationProvider authenticationProvider(final UserDetailsService userDetailsService, final PasswordEncoder passwordEncoder) {
        DaoAuthenticationProvider authProvider = new DaoAuthenticationProvider(userDetailsService);

        authProvider.setPasswordEncoder(passwordEncoder);
        return authProvider;
    }
}
