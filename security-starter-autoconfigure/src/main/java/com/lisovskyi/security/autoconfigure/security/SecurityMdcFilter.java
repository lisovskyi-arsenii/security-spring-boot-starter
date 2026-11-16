package com.lisovskyi.security.autoconfigure.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.NonNull;
import org.slf4j.MDC;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Puts {@code userId} and {@code clientIp} into the logging MDC for the duration of a request.
 *
 * <p>{@code clientIp} is {@link HttpServletRequest#getRemoteAddr()} and nothing else. The
 * {@code X-Forwarded-For} header is written by the client, so reading it here would let anyone
 * forge the address (and inject text) into the audit log. Behind a reverse proxy, set
 * {@code server.forward-headers-strategy=native} in the application: the container then trusts
 * the header only from configured proxies and exposes the real client address through
 * {@code getRemoteAddr()}, which is what this filter reads.
 */
public class SecurityMdcFilter extends OncePerRequestFilter {

    private static final String USER_ID_MDC_KEY = "userId";
    private static final String CLIENT_IP_MDC_KEY = "clientIp";

    @Override
    protected void doFilterInternal(
            @NonNull final HttpServletRequest request,
            @NonNull final HttpServletResponse response,
            @NonNull final FilterChain filterChain
    ) throws ServletException, IOException {
        try {
            SecurityUtils.getCurrentUserId().ifPresent(id -> MDC.put(USER_ID_MDC_KEY, id.toString()));
            MDC.put(CLIENT_IP_MDC_KEY, request.getRemoteAddr());
            filterChain.doFilter(request, response);
        } finally {
            MDC.remove(USER_ID_MDC_KEY);
            MDC.remove(CLIENT_IP_MDC_KEY);
        }
    }
}
