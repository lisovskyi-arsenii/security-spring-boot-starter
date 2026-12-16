package com.lisovskyi.security.autoconfigure.aot;

import io.jsonwebtoken.Jwts;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.TypeReference;
import org.springframework.aot.hint.predicate.RuntimeHintsPredicates;
import org.springframework.core.io.support.SpringFactoriesLoader;

import java.io.IOException;
import java.net.JarURLConnection;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.TreeSet;
import java.util.jar.JarFile;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityRuntimeHintsTest {

    private static final Pattern IMPL_CLASS_NAME =
            Pattern.compile("io\\.jsonwebtoken\\.impl\\.(?:[a-z]+\\.)*[A-Z][A-Za-z0-9_$]*");

    private final RuntimeHints hints = registeredHints();

    private static RuntimeHints registeredHints() {
        RuntimeHints hints = new RuntimeHints();
        new SecurityRuntimeHints().registerHints(hints, SecurityRuntimeHintsTest.class.getClassLoader());
        return hints;
    }

    @Test
    void coversEveryImplementationClassThatTheJjwtApiLoadsByName() throws IOException {
        Set<String> loadedByName = classNamesMentionedByTheJjwtApi();

        assertThat(loadedByName).hasSizeGreaterThan(15);
        assertThat(loadedByName).allSatisfy(name -> assertThat(isHinted(name)).as(name).isTrue());
    }

    @Test
    void coversTheServicesThatJjwtFindsThroughTheServiceLoader() {
        assertThat(isHinted("io.jsonwebtoken.jackson.io.JacksonSerializer")).isTrue();
        assertThat(isHinted("io.jsonwebtoken.jackson.io.JacksonDeserializer")).isTrue();
        assertThat(RuntimeHintsPredicates.resource()
                .forResource("META-INF/services/io.jsonwebtoken.io.Serializer")
                .test(hints)).isTrue();
    }

    @Test
    void coversTheCacheClassesThatCaffeineCreatesForTheInMemoryBlacklist() {
        assertThat(isHinted("com.github.benmanes.caffeine.cache.SSMSA")).isTrue();
        assertThat(isHinted("com.github.benmanes.caffeine.cache.PSWMS")).isTrue();
    }

    /** Bean validation reads the fields of {@code @Validated} properties by reflection. */
    @ParameterizedTest
    @CsvSource({
            "com.lisovskyi.security.autoconfigure.security.SecurityProperties, argon",
            "com.lisovskyi.security.autoconfigure.security.SecurityProperties$ArgonProperties, memory",
            "com.lisovskyi.security.autoconfigure.cookie.CookieProperties, sameSite"
    })
    void coversTheValidatedProperties(String type, String field) throws ClassNotFoundException {
        assertThat(RuntimeHintsPredicates.reflection()
                .onFieldAccess(Class.forName(type), field)
                .test(hints)).isTrue();
    }

    @Test
    void isRegisteredForAotProcessing() {
        assertThat(SpringFactoriesLoader.forResourceLocation("META-INF/spring/aot.factories")
                        .load(org.springframework.aot.hint.RuntimeHintsRegistrar.class))
                .anyMatch(SecurityRuntimeHints.class::isInstance);
    }

    private boolean isHinted(String className) {
        return RuntimeHintsPredicates.reflection().onType(TypeReference.of(className)).test(hints);
    }

    /** Reads the constant pools of jjwt-api, so an upgrade that loads a new class fails this test. */
    private static Set<String> classNamesMentionedByTheJjwtApi() throws IOException {
        var resource = Jwts.class.getResource("Jwts.class");
        assertThat(resource).isNotNull();
        JarFile jar = ((JarURLConnection) resource.openConnection()).getJarFile();

        Set<String> names = new TreeSet<>();
        var entries = jar.entries();
        while (entries.hasMoreElements()) {
            var entry = entries.nextElement();
            if (!entry.getName().endsWith(".class")) {
                continue;
            }
            try (var stream = jar.getInputStream(entry)) {
                Matcher matcher = IMPL_CLASS_NAME.matcher(new String(stream.readAllBytes(), StandardCharsets.ISO_8859_1));
                while (matcher.find()) {
                    names.add(matcher.group());
                }
            }
        }
        return names;
    }
}
