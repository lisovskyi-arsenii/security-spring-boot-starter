package com.lisovskyi.security.autoconfigure.security;

import com.lisovskyi.security.autoconfigure.TestProperties;
import com.lisovskyi.security.autoconfigure.cookie.CsrfCookieFilter;
import com.lisovskyi.security.autoconfigure.security.jwt.JwtAuthFilter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class DefaultSecurityAutoConfigurationPasswordEncoderTest {

    private static PasswordEncoder passwordEncoderFor(SecurityProperties.ArgonProperties argon) {
        SecurityProperties properties = new SecurityProperties(
                List.of("*"), List.of("GET"), List.of("*"), List.of(), true, false, false, argon);
        DefaultListableBeanFactory beanFactory = new DefaultListableBeanFactory();

        return new DefaultSecurityAutoConfiguration(
                properties,
                beanFactory.getBeanProvider(JwtAuthFilter.class),
                beanFactory.getBeanProvider(CsrfCookieFilter.class),
                beanFactory.getBeanProvider(SecurityMdcFilter.class),
                null,
                List.of(),
                TestProperties.cookie()
        ).passwordEncoder();
    }

    @Test
    void passwordEncoderIsArgon2() {
        PasswordEncoder encoder = passwordEncoderFor(new SecurityProperties.ArgonProperties(16, 32, 1, 1024, 1));

        assertThat(encoder).isInstanceOf(Argon2PasswordEncoder.class);
    }

    @Test
    void hashesWithConfiguredArgonParameters() {
        PasswordEncoder encoder = passwordEncoderFor(new SecurityProperties.ArgonProperties(16, 32, 2, 2048, 3));

        String hash = encoder.encode("s3cret-password");

        assertThat(hash).startsWith("$argon2id$").contains("m=2048,t=3,p=2");
    }

    @Test
    void matchesCorrectPasswordAndRejectsWrongOne() {
        PasswordEncoder encoder = passwordEncoderFor(new SecurityProperties.ArgonProperties(16, 32, 1, 1024, 1));

        String hash = encoder.encode("s3cret-password");

        assertThat(encoder.matches("s3cret-password", hash)).isTrue();
        assertThat(encoder.matches("wrong-password", hash)).isFalse();
    }

    @Test
    void producesDifferentHashesForTheSamePasswordBecauseOfRandomSalt() {
        PasswordEncoder encoder = passwordEncoderFor(new SecurityProperties.ArgonProperties(16, 32, 1, 1024, 1));

        assertThat(encoder.encode("s3cret-password")).isNotEqualTo(encoder.encode("s3cret-password"));
    }
}
