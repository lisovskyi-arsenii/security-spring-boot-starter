package com.lisovskyi.security.autoconfigure.cookie;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;

import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Validation of the SameSite values. The record is built with the real {@link Binder} (so the
 * {@code @DefaultValue} defaults apply) and then handed to a {@link Validator}, which is what Spring
 * Boot does for a {@code @Validated} configuration class during startup.
 */
class CookiePropertiesTest {

    private final Validator validator = Validation.buildDefaultValidatorFactory().getValidator();

    private static CookieProperties bind(Map<String, String> source) {
        return new Binder(new MapConfigurationPropertySource(source)).bindOrCreate("app.cookie", CookieProperties.class);
    }

    @Test
    void defaultsAreValid() {
        assertThat(validator.validate(bind(Map.of()))).isEmpty();
    }

    @Test
    void acceptsAllSameSiteValuesRegardlessOfCase() {
        for (String value : new String[] {"Strict", "lax", "NONE"}) {
            assertThat(validator.validate(bind(Map.of("app.cookie.same-site", value)))).isEmpty();
        }
    }

    @Test
    void rejectsAnInvalidSameSiteValue() {
        Set<ConstraintViolation<CookieProperties>> violations =
                validator.validate(bind(Map.of("app.cookie.same-site", "Whatever")));

        assertThat(violations).anySatisfy(v -> assertThat(v.getPropertyPath().toString()).isEqualTo("sameSite"));
    }

    @Test
    void rejectsAnInvalidCsrfSameSiteValue() {
        Set<ConstraintViolation<CookieProperties>> violations =
                validator.validate(bind(Map.of("app.cookie.csrf-same-site", "invalid")));

        assertThat(violations).anySatisfy(v -> assertThat(v.getPropertyPath().toString()).isEqualTo("csrfSameSite"));
    }
}
