package com.lisovskyi.security.autoconfigure.aot;

import com.lisovskyi.security.autoconfigure.cookie.CookieProperties;
import com.lisovskyi.security.autoconfigure.security.SecurityProperties;
import org.springframework.aot.hint.MemberCategory;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.RuntimeHintsRegistrar;
import org.springframework.aot.hint.TypeReference;

import java.util.List;

/**
 * What a GraalVM native image cannot find out by itself. {@code jjwt-api} loads its implementation
 * classes by name, and Caffeine picks generated classes by name from the cache's configuration;
 * without these hints the application does not start.
 */
public class SecurityRuntimeHints implements RuntimeHintsRegistrar {

    private static final List<String> JJWT_CLASSES = List.of(
            "io.jsonwebtoken.impl.DefaultClaimsBuilder$Supplier",
            "io.jsonwebtoken.impl.DefaultJwtBuilder$Supplier",
            "io.jsonwebtoken.impl.DefaultJwtHeaderBuilder$Supplier",
            "io.jsonwebtoken.impl.DefaultJwtParserBuilder$Supplier",
            "io.jsonwebtoken.impl.io.StandardCompressionAlgorithms",
            "io.jsonwebtoken.impl.security.DefaultDynamicJwkBuilder$Supplier",
            "io.jsonwebtoken.impl.security.DefaultJwkParserBuilder$Supplier",
            "io.jsonwebtoken.impl.security.DefaultJwkSetBuilder$Supplier",
            "io.jsonwebtoken.impl.security.DefaultJwkSetParserBuilder$Supplier",
            "io.jsonwebtoken.impl.security.DefaultKeyOperationBuilder$Supplier",
            "io.jsonwebtoken.impl.security.DefaultKeyOperationPolicyBuilder$Supplier",
            "io.jsonwebtoken.impl.security.JwksBridge",
            "io.jsonwebtoken.impl.security.KeysBridge",
            "io.jsonwebtoken.impl.security.StandardCurves",
            "io.jsonwebtoken.impl.security.StandardEncryptionAlgorithms",
            "io.jsonwebtoken.impl.security.StandardHashAlgorithms",
            "io.jsonwebtoken.impl.security.StandardKeyAlgorithms",
            "io.jsonwebtoken.impl.security.StandardKeyOperations",
            "io.jsonwebtoken.impl.security.StandardSecureDigestAlgorithms",
            // Found through ServiceLoader.
            "io.jsonwebtoken.jackson.io.JacksonDeserializer",
            "io.jsonwebtoken.jackson.io.JacksonSerializer");

    /** The cache and its node for {@code InMemoryJwtBlacklistService}. */
    private static final List<String> CAFFEINE_CLASSES = List.of(
            "com.github.benmanes.caffeine.cache.SSMSA",
            "com.github.benmanes.caffeine.cache.PSWMS");

    /** {@code @Validated}: bean validation reads their fields, which binding hints do not cover. */
    private static final List<Class<?>> VALIDATED_PROPERTIES = List.of(
            SecurityProperties.class, SecurityProperties.ArgonProperties.class, CookieProperties.class);

    @Override
    public void registerHints(final RuntimeHints hints, final ClassLoader classLoader) {
        JJWT_CLASSES.forEach(name -> hints.reflection().registerType(
                TypeReference.of(name),
                MemberCategory.INVOKE_PUBLIC_CONSTRUCTORS,
                MemberCategory.INVOKE_PUBLIC_METHODS));
        CAFFEINE_CLASSES.forEach(name -> hints.reflection().registerType(
                TypeReference.of(name),
                MemberCategory.INVOKE_DECLARED_CONSTRUCTORS,
                MemberCategory.ACCESS_DECLARED_FIELDS));
        VALIDATED_PROPERTIES.forEach(type -> hints.reflection().registerType(
                type,
                MemberCategory.ACCESS_DECLARED_FIELDS,
                MemberCategory.INVOKE_PUBLIC_METHODS));
        hints.resources().registerPattern("META-INF/services/io.jsonwebtoken.*");
    }
}
