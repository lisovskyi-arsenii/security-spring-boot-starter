package com.lisovskyi.security.autoconfigure.security;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Positive;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

@Validated
@ConfigurationProperties(prefix = "app.security")
public record SecurityProperties(

        @DefaultValue("*") List<String> allowedOrigins,

        @DefaultValue({"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}) List<String> allowedMethods,

        @DefaultValue("*") List<String> allowedHeaders,

        List<String> publicPaths,

        @DefaultValue("true") boolean includeDefaultPublicPaths,

        @DefaultValue("false") boolean allowCredentials,

        /**
         * Also derive Spring Security authorities from the JWT's {@code roles} claim
         * ({@code ROLE_<role>}), in addition to whatever {@code UserByIdDetailsService} returned.
         * Off by default. For a service whose principal is built from the user id alone (no user
         * table to read a role from), this is the only way {@code hasRole(...)} can ever match.
         */
        @DefaultValue("false") boolean rolesFromClaims,

        @DefaultValue @Valid ArgonProperties argon
) {
    private static final List<String> DEFAULT_PUBLIC_PATHS = List.of(
            "/auth/**",
            "/error/**",
            "/swagger-ui/**",
            "/v3/api-docs/**",
            "/.well-known/jwks.json"
    );

    public SecurityProperties {
        publicPaths = mergePublicPaths(includeDefaultPublicPaths, publicPaths);

        if (allowCredentials && allowedOrigins != null && allowedOrigins.contains("*")) {
            throw new IllegalArgumentException(
                    "app.security.allow-credentials=true cannot be combined with allowed-origins "
                            + "containing '*'. List the exact origins instead; patterns such as "
                            + "https://*.example.com are allowed.");
        }
    }

    private static List<String> mergePublicPaths(boolean includeDefaults, List<String> custom) {
        Set<String> combined = new LinkedHashSet<>();
        if (includeDefaults) {
            combined.addAll(DEFAULT_PUBLIC_PATHS);
        }
        if (custom != null) {
            combined.addAll(custom);
        }

        return List.copyOf(combined);
    }

    public record ArgonProperties(
            @DefaultValue("16") @Positive int saltLength,
            @DefaultValue("32") @Positive int hashLength,
            @DefaultValue("1") @Positive int parallelism,
            @DefaultValue("19456") @Positive int memory,
            @DefaultValue("2") @Positive int iterations
    ) {}
}
