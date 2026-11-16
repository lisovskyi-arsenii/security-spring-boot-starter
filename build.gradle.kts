plugins {
    `java-library`
    alias(libs.plugins.spring.dependency.management)
    alias(libs.plugins.maven.publish.plugin)
}

subprojects {
    plugins.apply("java-library")

    group = rootProject.group
    version = rootProject.version

    java {
        toolchain {
            languageVersion.set(JavaLanguageVersion.of(25))
        }
    }

    // Build with a recent JDK but emit Java 17 bytecode (Spring Boot 4's baseline), otherwise
    // consumers on JDK 17/21 cannot load the starter's classes.
    tasks.withType<JavaCompile>().configureEach {
        options.release.set(17)
    }

    // Coverage report after every test run: build/reports/jacoco/test/html/index.html
    plugins.apply("jacoco")

    configure<JacocoPluginExtension> {
        toolVersion = "0.8.16"
    }

    tasks.withType<Test>().configureEach {
        finalizedBy(tasks.named("jacocoTestReport"))
    }

    tasks.withType<JacocoReport>().configureEach {
        reports {
            xml.required.set(true)
            html.required.set(true)
        }
    }

    // `check` (and therefore `build`) fails when a module drops below 80% line coverage.
    tasks.withType<JacocoCoverageVerification>().configureEach {
        violationRules {
            rule {
                limit {
                    counter = "LINE"
                    value = "COVEREDRATIO"
                    minimum = "0.80".toBigDecimal()
                }
            }
        }
    }

    tasks.named("check") {
        dependsOn(tasks.withType<JacocoCoverageVerification>())
    }

    // Compile with the build JDK but run the tests on another one, to prove the Java 17 bytecode
    // works there:  ./gradlew test -PtestJavaVersion=17
    val testJavaVersion = providers.gradleProperty("testJavaVersion").map(String::toInt)
    val toolchainService = extensions.getByType<JavaToolchainService>()

    tasks.withType<Test>().configureEach {
        testJavaVersion.orNull?.let { version ->
            javaLauncher.set(toolchainService.launcherFor {
                languageVersion.set(JavaLanguageVersion.of(version))
            })
        }
    }
}

dependencyManagement {
    imports {
        mavenBom(libs.spring.boot.dependencies.get().toString())
    }
}

dependencies {
    api(project(":security-starter-core"))
    api(project(":security-starter-autoconfigure"))
    api(libs.spring.boot.starter.security)
    api(libs.spring.boot.starter.web)
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(libs.versions.java.get()))
    }

    // The aggregator has no sources, hence no --release flag to derive its published
    // org.gradle.jvm.version from; it would fall back to the toolchain (25) and Gradle consumers on
    // JDK 17/21 could not resolve the starter ("only compatible with JVM runtime version 25").
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

mavenPublishing {
    publishToMavenCentral()
    // Sign only when a key is configured, so `./gradlew publishToMavenLocal` works for contributors.
    // A release supplies one of these properties; without it Maven Central rejects the unsigned upload.
    if (listOf("signingInMemoryKey", "signing.keyId", "signing.gnupg.keyName").any { providers.gradleProperty(it).isPresent }) {
        signAllPublications()
    }

    coordinates(
        groupId = project.group.toString(),
        artifactId = "lisovskyi-security-starter",
        version = project.version.toString()
    )

    pom {
        name.set("Lisovskyi Security Spring Boot Starter")
        description.set("Stateless JWT authentication, CSRF/CORS protection, and cookie-based session security auto-configuration starter for Spring Boot")
        inceptionYear.set("2026")
        url.set("https://github.com/lisovskyi-arsenii/security-spring-boot-starter")
        licenses {
            license {
                name.set("The Apache License, Version 2.0")
                url.set("http://www.apache.org/licenses/LICENSE-2.0.txt")
            }
        }
        developers {
            developer {
                id.set("lisovskyi-arsenii")
                name.set("Arsenii Lisovskyi")
            }
        }
        scm {
            url.set("https://github.com/lisovskyi-arsenii/security-spring-boot-starter")
            connection.set("scm:git:git://github.com/lisovskyi-arsenii/security-spring-boot-starter.git")
            developerConnection.set("scm:git:ssh://git@github.com/lisovskyi-arsenii/security-spring-boot-starter.git")
        }
    }
}

tasks.withType<GenerateModuleMetadata>().configureEach {
    suppressedValidationErrors.add("dependencies-without-versions")
}
