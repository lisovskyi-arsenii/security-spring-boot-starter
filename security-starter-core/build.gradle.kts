plugins {
    `java-library`
    alias(libs.plugins.spring.dependency.management)
    alias(libs.plugins.maven.publish.plugin)
}

dependencyManagement {
    imports {
        mavenBom(libs.spring.boot.dependencies.get().toString())
    }
}

dependencies {
    compileOnly(libs.spring.boot.starter.security)
    compileOnly(libs.spring.security.core)
    compileOnly(libs.spring.security.web)
    compileOnly(libs.spring.security.config)
    compileOnly(libs.spring.boot.autoconfigure)
    compileOnly(libs.spring.boot.starter.validation)

    annotationProcessor(libs.spring.boot.configuration.processor)

    testImplementation(libs.junit.jupiter)
    testImplementation(libs.assertj.core)
    testImplementation(libs.spring.boot.starter.security)
    testImplementation(libs.spring.boot.starter.validation)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.test {
    useJUnitPlatform()
}

// The configuration processor merges META-INF/additional-spring-configuration-metadata.json into
// the generated metadata, so the resources have to be processed before the sources are compiled.
tasks.named("compileJava") {
    inputs.files(tasks.named("processResources"))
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
        artifactId = "security-starter-core",
        version = project.version.toString()
    )

    pom {
        name.set("Lisovskyi Security Starter Core")
        description.set("Public API module (interfaces, annotations, properties) of the Lisovskyi security starter")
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
