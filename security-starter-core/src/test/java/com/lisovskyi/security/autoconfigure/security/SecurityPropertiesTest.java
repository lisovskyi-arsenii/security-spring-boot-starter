package com.lisovskyi.security.autoconfigure.security;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SecurityPropertiesTest {

    private static final Validator VALIDATOR = Validation.buildDefaultValidatorFactory().getValidator();

    private static SecurityProperties bind(Map<String, String> source) {
        return new Binder(new MapConfigurationPropertySource(source))
                .bindOrCreate("app.security", SecurityProperties.class);
    }

    @Test
    void includesDefaultPublicPathsByDefault() {
        SecurityProperties properties = bind(Map.of());

        assertThat(properties.publicPaths()).contains("/auth/**", "/error/**", "/.well-known/jwks.json");
    }

    @Test
    void mergesUserConfiguredPathsWithTheDefaultsWithoutDuplicates() {
        SecurityProperties properties = bind(Map.of("app.security.public-paths", "/custom/**,/auth/**"));

        assertThat(properties.publicPaths())
                .contains("/custom/**", "/auth/**", "/error/**")
                .doesNotHaveDuplicates();
    }

    @Test
    void excludesDefaultPathsWhenDisabled() {
        SecurityProperties properties = bind(Map.of(
                "app.security.include-default-public-paths", "false",
                "app.security.public-paths", "/custom/**"));

        assertThat(properties.publicPaths()).containsExactly("/custom/**");
    }

    @Test
    void returnsEmptyWhenDefaultsDisabledAndNoCustomPathsConfigured() {
        SecurityProperties properties = bind(Map.of("app.security.include-default-public-paths", "false"));

        assertThat(properties.publicPaths()).isEmpty();
    }

    @Test
    void defaultsMatchTheDocumentedOutOfTheBoxBehaviour() {
        SecurityProperties properties = bind(Map.of());

        assertThat(properties.allowedOrigins()).containsExactly("*");
        assertThat(properties.allowedHeaders()).containsExactly("*");
        assertThat(properties.allowedMethods())
                .containsExactly("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS");
        assertThat(properties.allowCredentials()).isFalse();
    }

    @Test
    void credentialsWithTheDefaultWildcardOriginAreRejectedAtStartup() {
        assertThatThrownBy(() -> bind(Map.of("app.security.allow-credentials", "true")))
                .hasRootCauseInstanceOf(IllegalArgumentException.class)
                .rootCause().hasMessageContaining("allow-credentials").hasMessageContaining("'*'");
    }

    @Test
    void credentialsWithAnExplicitWildcardAmongOtherOriginsAreRejected() {
        assertThatThrownBy(() -> bind(Map.of(
                "app.security.allow-credentials", "true",
                "app.security.allowed-origins", "https://app.example.com,*")))
                .hasRootCauseInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void credentialsWithExactAndSubdomainPatternOriginsAreAccepted() {
        SecurityProperties properties = bind(Map.of(
                "app.security.allow-credentials", "true",
                "app.security.allowed-origins", "https://app.example.com,https://*.example.org"));

        assertThat(properties.allowCredentials()).isTrue();
        assertThat(properties.allowedOrigins())
                .containsExactly("https://app.example.com", "https://*.example.org");
    }

    @Test
    void wildcardOriginIsFineWhileCredentialsStayDisabled() {
        assertThat(bind(Map.of("app.security.allowed-origins", "*")).allowedOrigins()).containsExactly("*");
    }

    @Test
    void rolesFromClaimsIsOffByDefaultSoExistingServicesBehaveAsBefore() {
        assertThat(bind(Map.of()).rolesFromClaims()).isFalse();
    }

    @Test
    void rolesFromClaimsCanBeSwitchedOn() {
        assertThat(bind(Map.of("app.security.roles-from-claims", "true")).rolesFromClaims()).isTrue();
    }

    @Test
    void argonDefaultsAreAppliedWhenNothingIsConfigured() {
        SecurityProperties.ArgonProperties argon = bind(Map.of()).argon();

        assertThat(argon).isEqualTo(new SecurityProperties.ArgonProperties(16, 32, 1, 19_456, 2));
    }

    @Test
    void argonValuesAreBoundAndUnsetOnesKeepTheirDefaults() {
        SecurityProperties.ArgonProperties argon = bind(Map.of(
                "app.security.argon.memory", "65536",
                "app.security.argon.iterations", "3")).argon();

        assertThat(argon.memory()).isEqualTo(65_536);
        assertThat(argon.iterations()).isEqualTo(3);
        assertThat(argon.saltLength()).isEqualTo(16);
        assertThat(argon.hashLength()).isEqualTo(32);
        assertThat(argon.parallelism()).isEqualTo(1);
    }

    @Test
    void rejectsNonPositiveArgonValues() {
        SecurityProperties properties = new SecurityProperties(
                List.of("*"), List.of("GET"), List.of("*"), List.of(), true, false, false,
                new SecurityProperties.ArgonProperties(16, 32, 1, 0, -1));

        Set<ConstraintViolation<SecurityProperties>> violations = VALIDATOR.validate(properties);

        assertThat(violations)
                .extracting(violation -> violation.getPropertyPath().toString())
                .containsExactlyInAnyOrder("argon.memory", "argon.iterations");
    }
}
