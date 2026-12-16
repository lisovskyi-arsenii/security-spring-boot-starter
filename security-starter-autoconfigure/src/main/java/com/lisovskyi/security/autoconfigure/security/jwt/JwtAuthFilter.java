package com.lisovskyi.security.autoconfigure.security.jwt;

import com.lisovskyi.security.autoconfigure.cookie.CookieService;
import com.lisovskyi.security.autoconfigure.security.UserByIdDetailsService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.NonNull;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.authentication.WebAuthenticationDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerExceptionResolver;
import org.springframework.web.servlet.ModelAndView;

import java.io.IOException;
import java.util.Collection;
import java.util.Optional;

public class JwtAuthFilter extends OncePerRequestFilter {

    private static final String AUTHORIZATION_HEADER = "Authorization";
    private static final String BEARER_PREFIX = "Bearer ";

    private final JwtService jwtService;
    private final CookieService cookieService;
    private final UserByIdDetailsService userDetailsService;
    private final JwtBlacklistService jwtBlacklistService;
    private final HandlerExceptionResolver exceptionResolver;
    private final boolean rolesFromClaims;

    public JwtAuthFilter(
            @NonNull final JwtService jwtService,
            @NonNull final CookieService cookieService,
            @NonNull final UserByIdDetailsService userDetailsService,
            @NonNull final JwtBlacklistService jwtBlacklistService,
            @NonNull @Qualifier("handlerExceptionResolver") final HandlerExceptionResolver handlerExceptionResolver
    ) {
        this(jwtService, cookieService, userDetailsService, jwtBlacklistService, handlerExceptionResolver, false);
    }

    /**
     * @param rolesFromClaims also grant {@code ROLE_<role>} for every entry of the token's
     *                        {@code roles} claim (see {@code app.security.roles-from-claims})
     */
    public JwtAuthFilter(
            @NonNull final JwtService jwtService,
            @NonNull final CookieService cookieService,
            @NonNull final UserByIdDetailsService userDetailsService,
            @NonNull final JwtBlacklistService jwtBlacklistService,
            @NonNull @Qualifier("handlerExceptionResolver") final HandlerExceptionResolver handlerExceptionResolver,
            final boolean rolesFromClaims
    ) {
        this.jwtService = jwtService;
        this.cookieService = cookieService;
        this.userDetailsService = userDetailsService;
        this.jwtBlacklistService = jwtBlacklistService;
        this.exceptionResolver = handlerExceptionResolver;
        this.rolesFromClaims = rolesFromClaims;
    }

    @Override
    protected void doFilterInternal(
            @NonNull final HttpServletRequest request,
            @NonNull final HttpServletResponse response,
            @NonNull final FilterChain filterChain
    ) throws ServletException, IOException {
        try {
            authenticate(request);
        } catch (Exception e) {
            SecurityContextHolder.clearContext();
            handleAuthenticationFailure(request, response, e);
            return;
        }

        // Deliberately outside the try block: only authentication failures belong to the
        // resolver. Whatever the rest of the application throws must propagate untouched,
        // otherwise an unresolved exception would be swallowed and answered with an empty 200.
        filterChain.doFilter(request, response);
    }

    private void authenticate(@NonNull final HttpServletRequest request) {
        String rawToken = extractTokenFromHeader(request);

        if (rawToken == null) {
            rawToken = cookieService.getAccessTokenCookie(request).orElse(null);
        }

        if (rawToken == null || rawToken.isBlank()) {
            return;
        }

        Optional<ParsedJwt> parsedOpt = jwtService.parseJwtToken(rawToken);
        if (parsedOpt.isEmpty()) {
            return;
        }

        ParsedJwt parsedJwt = parsedOpt.get();

        if (jwtBlacklistService.isBlacklisted(parsedJwt.rawToken())) {
            // A revoked token is simply not an authentication: public paths keep working and
            // protected ones answer 401. Debug level, because a stale cookie or a replayed token
            // would otherwise fill the log with one warning per request.
            logger.debug("Ignoring a blacklisted JWT");
            return;
        }

        if (parsedJwt.subject() != null && SecurityContextHolder.getContext().getAuthentication() == null) {
            authenticateUser(request, parsedJwt);
        }
    }

    private void handleAuthenticationFailure(
            @NonNull final HttpServletRequest request,
            @NonNull final HttpServletResponse response,
            @NonNull final Exception e
    ) throws ServletException {
        ModelAndView handled = exceptionResolver.resolveException(request, response, null, e);
        if (handled != null) {
            return;
        }
        // No resolver claimed it. Surface the failure so the container answers with an error
        // instead of leaving an untouched, empty 200 response behind.
        if (e instanceof RuntimeException runtimeException) {
            throw runtimeException;
        }
        throw new ServletException(e);
    }

    private String extractTokenFromHeader(@NonNull final HttpServletRequest request) {
        final String authHeader = request.getHeader(AUTHORIZATION_HEADER);
        if (authHeader != null && authHeader.startsWith(BEARER_PREFIX)) {
            return authHeader.substring(BEARER_PREFIX.length());
        }
        return null;
    }

    private void authenticateUser(@NonNull final HttpServletRequest request, @NonNull final ParsedJwt parsedJwt) {
        try {
            String subject = parsedJwt.subject();
            if (subject == null) {
                throw new IllegalArgumentException("Subject is null");
            }

            final long userId = Long.parseLong(subject);
            final UserDetails userDetails = userDetailsService.loadUserById(userId);

            // The same account checks Spring Security applies on a password login: a token issued
            // before the account was blocked must stop working.
            if (!isUsable(userDetails)) {
                logger.debug("Ignoring a JWT of a disabled, locked or expired account");
                return;
            }

            // The principal only knows what loadUserById(userId) could tell it. A service without a
            // user table has no role to give it, so optionally take the roles from the token itself.
            Collection<? extends GrantedAuthority> authorities = userDetails.getAuthorities();
            if (rolesFromClaims) {
                authorities = JwtRoleAuthorities.merge(authorities, JwtRoleAuthorities.fromClaims(parsedJwt.claims()));
            }

            UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken(
                    userDetails,
                    null,
                    authorities
            );
            WebAuthenticationDetails webDetails = new WebAuthenticationDetailsSource().buildDetails(request);
            authToken.setDetails(new JwtAuthenticationDetails(webDetails, parsedJwt.claims()));
            SecurityContextHolder.getContext().setAuthentication(authToken);
        } catch (NumberFormatException | UsernameNotFoundException e) {
            logger.warn("Security load failed: " + e.getMessage());
            SecurityContextHolder.clearContext();
        }
    }

    private static boolean isUsable(@NonNull final UserDetails user) {
        return user.isEnabled()
                && user.isAccountNonLocked()
                && user.isAccountNonExpired()
                && user.isCredentialsNonExpired();
    }
}
