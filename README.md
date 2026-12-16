# lisovskyi-security-starter

![Java](https://img.shields.io/badge/Java-17%2B-orange?logo=openjdk)
![Spring Boot](https://img.shields.io/badge/Spring%20Boot-4.1.2-brightgreen?logo=springboot)
![Spring Security](https://img.shields.io/badge/Spring%20Security-BOM--managed-brightgreen?logo=springsecurity)
![Version](https://img.shields.io/badge/version-2.1.0-blue)
![License](https://img.shields.io/badge/license-Apache%202.0-green)
[![CI](https://github.com/lisovskyi-arsenii/security-spring-boot-starter/actions/workflows/ci.yml/badge.svg)](https://github.com/lisovskyi-arsenii/security-spring-boot-starter/actions/workflows/ci.yml)

A production-grade Spring Boot security auto-configuration library. It ships stateless JWT authentication, CSRF protection, CORS configuration, cookie management, and a JWT token blacklist — all wired automatically, fully overridable, and split into a clean two-module architecture.

---

## Project Overview

Securing a Spring Boot microservice requires wiring together many concerns: JWT parsing and validation, stateless session management, CSRF token handling, CORS policies, password encoding, exception delegation, and logout-safe token revocation. Doing this per-service leads to copy-paste security code that is easy to get wrong.

`lisovskyi-security-starter` encapsulates all of these concerns in a single dependency. The consumer service only needs to implement two interfaces (`SecurityPrincipal` and `UserByIdDetailsService`) and provide a signing key — the rest is handled automatically.

### Module breakdown

| Module | Artifact ID | Purpose |
|---|---|---|
| `security-starter-core` | `security-starter-core` | Public API: interfaces, annotations, properties, utilities |
| `security-starter-autoconfigure` | `security-starter-autoconfigure` | Auto-configuration: `SecurityFilterChain`, `JwtService`, `CookieService`, blacklist implementations |
| Root project | `lisovskyi-security-starter` | Aggregator that re-exports both modules as a single dependency |

---

## Features

- ✅ **Stateless JWT authentication** — `JwtAuthFilter` intercepts every request, extracts the token from the `Authorization: Bearer …` header or an HTTP-only cookie, validates it, and populates the `SecurityContextHolder`.
- ✅ **Dual token strategy** — `JwtService` generates short-lived access tokens (15 min default) and long-lived refresh tokens (7 days default).
- ✅ **JWT blacklist** — `JwtBlacklistService` interface with two auto-configured implementations:
  - `RedisJwtBlacklistService` — activated automatically when a `StringRedisTemplate` bean is present (recommended for distributed/microservice environments).
  - `InMemoryJwtBlacklistService` — Caffeine-backed fallback for single-node deployments (logs a warning at startup).
  - Token hashes (SHA-256) are stored instead of raw tokens.
- ✅ **Cookie management** — `CookieService` sets and clears `HttpOnly`, `Secure`, `SameSite` cookies for access and refresh tokens with configurable paths and TTLs.
- ✅ **CSRF protection** — cookie-based CSRF token repository (`CookieCsrfTokenRepository`) with public paths excluded automatically.
- ✅ **CORS configuration** — configurable allowed origins, methods, headers, and credentials.
- ✅ **Security headers** — `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'self'`, HSTS with subdomains enabled.
- ✅ **MDC tracing** — `SecurityMdcFilter` populates MDC after authentication for structured log correlation.
- ✅ **`@CurrentUser` annotation** — injects the current `SecurityPrincipal` directly into controller method parameters (returns `null` for anonymous users).
- ✅ **`SecurityUtils`** — static helpers to retrieve the current authentication, principal, or user ID from the `SecurityContextHolder`.
- ✅ **`SecurityFilterChainCustomizer`** — functional interface to extend the default `SecurityFilterChain` without replacing it entirely.
- ✅ **Fully conditional** — every bean is `@ConditionalOnMissingBean`, so any part can be replaced without touching the starter.

---

## Technologies Used

| Technology | Version |
|---|---|
| Java | 17+ (built with JDK 25, bytecode targets Java 17) |
| Spring Boot BOM | 4.1.2 |
| Spring Security | (BOM-managed) |
| Spring Web | (BOM-managed) |
| Spring Data Redis | (BOM-managed, **optional** — not pulled in transitively) |
| jjwt-api / jjwt-impl / jjwt-jackson | 0.13.0 |
| Caffeine | 3.2.4 |
| BouncyCastle (`bcprov-jdk18on`) | 1.87 (required by `Argon2PasswordEncoder`) |
| Gradle | (wrapper included) |

> **Java version note:** The library is built with JDK 25 but compiled with `--release 17`, so consumer services only need JDK **17 or later** — the baseline of Spring Boot 4.x.

---

## Project Structure

```
lisovskyi-security-starter/
├── security-starter-core/                              # Public API module
│   └── src/main/java/com/lisovskyi/security/autoconfigure/
│       ├── cookie/
│       │   └── CookieProperties.java                  # app.cookie.* configuration (record)
│       └── security/
│           ├── SecurityPrincipal.java                 # Interface: UserDetails + getId() + getRole()
│           ├── SecurityProperties.java                # app.security.* configuration (CORS, public paths, Argon2id)
│           ├── SecurityFilterChainCustomizer.java     # Hook to extend the default SecurityFilterChain
│           ├── SecurityUtils.java                     # Static helpers: getCurrentPrincipal(), getCurrentUserId(), getCurrentClaim()
│           ├── UserByIdDetailsService.java            # Interface: loadUserById(Long userId)
│           ├── annotation/
│           │   └── CurrentUser.java                   # Parameter annotation for @AuthenticationPrincipal
│           └── jwt/
│               ├── JwtProperties.java                 # app.jwt.* configuration (keys, expiry, issuer)
│               ├── JwtAuthenticationDetails.java      # Request details + every claim of the verified JWT
│               └── JwtBlacklistService.java           # Blacklist interface with SHA-256 hash helper
│
├── security-starter-autoconfigure/                    # Implementation module
│   └── src/main/java/com/lisovskyi/security/autoconfigure/
│       ├── SecurityAutoConfiguration.java             # Root @Configuration: wires all beans
│       ├── cookie/
│       │   ├── CookieService.java                     # Sets/clears access and refresh token cookies
│       │   └── CsrfCookieFilter.java                  # Refreshes CSRF cookie on each response
│       └── security/
│           ├── DefaultSecurityAutoConfiguration.java  # SecurityFilterChain, CORS, PasswordEncoder (Argon2id), AuthManager
│           ├── SecurityMdcFilter.java                 # Adds userId and clientIp to the logging MDC
│           ├── SpaCsrfTokenRequestHandler.java        # CSRF token handling for single-page apps
│           └── jwt/
│               ├── JwtService.java                    # Token generation and validation (JJWT, JWKS via Nimbus)
│               ├── ParsedJwt.java                     # A verified token: subject, claims, expiry
│               ├── JwtAuthFilter.java                 # OncePerRequestFilter — header + cookie extraction
│               ├── JwksController.java                # /.well-known/jwks.json (only when a private key is configured)
│               ├── OpaqueTokenService.java            # Random refresh tokens and their SHA-256 hashes
│               ├── InMemoryJwtBlacklistService.java   # Caffeine-backed blacklist (single-node)
│               └── RedisJwtBlacklistService.java      # Redis-backed blacklist (distributed, optional)
│
├── .github/workflows/ci.yml                           # Tests on JDK 17, 21 and 25
├── build.gradle.kts                                   # Root build — aggregates submodules, Java 17 target, JaCoCo
└── settings.gradle.kts                                # Includes security-starter-core and security-starter-autoconfigure
```

---

## Prerequisites

- Java **17+**
- Gradle (wrapper `gradlew` / `gradlew.bat` is bundled) to build the starter itself
- A Spring Boot **4.1.2** consumer project with `spring-boot-starter-security` and `spring-boot-starter-web`
- (Optional) Redis for distributed JWT blacklisting — add `spring-boot-starter-data-redis` to your own project; the starter does not bring it in

---

## Installation

Published to Maven Central via the [`com.vanniktech.maven.publish`](https://github.com/vanniktech/gradle-maven-publish-plugin) plugin — no extra repository declaration is needed beyond `mavenCentral()`. Each module (aggregator, `security-starter-core`, `security-starter-autoconfigure`) is published under its own artifact ID, all sharing the `io.github.lisovskyi-arsenii` group.

### Gradle (Kotlin DSL)

```kotlin
// build.gradle.kts
repositories {
    mavenCentral()
}

dependencies {
    implementation("io.github.lisovskyi-arsenii:lisovskyi-security-starter:2.1.0")
}
```

### Maven

```xml
<!-- pom.xml -->
<dependencies>
  <dependency>
    <groupId>io.github.lisovskyi-arsenii</groupId>
    <artifactId>lisovskyi-security-starter</artifactId>
    <version>2.1.0</version>
  </dependency>
</dependencies>
```

To build and test a change locally without waiting on a Central release, publish all modules to your local Maven repository instead:

```bash
./gradlew publishToMavenLocal
```

then add `mavenLocal()` to `repositories { }` in the consumer project.

> **Note:** If you only need the public API types (interfaces, annotations, properties) without the auto-configuration, depend on `io.github.lisovskyi-arsenii:security-starter-core:2.1.0` instead.

### Optional: Redis-backed token blacklist

Redis is not a dependency of the starter. To revoke tokens across several instances, add it to your own project; the starter then switches to `RedisJwtBlacklistService` on its own once a `StringRedisTemplate` bean exists:

```kotlin
implementation("org.springframework.boot:spring-boot-starter-data-redis")
```

Without it the starter falls back to an in-memory blacklist (see *Known Limitations*).

### Behind a reverse proxy

`SecurityMdcFilter` logs `request.getRemoteAddr()`; it never reads `X-Forwarded-For` itself, because that header is client-controlled. If the service runs behind a proxy or load balancer, let the container resolve the real client address by setting:

```yaml
server:
  forward-headers-strategy: native
```

---

## Configuration

### Required

Tokens are signed with **RS256**. Configure **exactly one** of the three modes below — the application refuses to start if none or several are set:

```yaml
# application.yml — pick ONE
app:
  jwt:
    private-key: "<base64 PKCS#8 RSA private key>"   # issuer: signs and verifies tokens, publishes /.well-known/jwks.json
    # public-key: "<base64 X.509 RSA public key>"    # verifier only: checks tokens issued elsewhere
    # jwks-uri: "https://idp.example.com/jwks.json"  # verifier only: keys fetched from a remote JWKS endpoint
```

`/.well-known/jwks.json` is only exposed in `private-key` mode. During key rotation keep the old key in `previous-private-key` (or `previous-public-key`) so tokens issued before the rotation stay valid.

> **Issuer is enforced in every mode.** A token is accepted only if its `iss` claim equals `app.jwt.issuer`. That includes `jwks-uri` mode, so set `app.jwt.issuer` to the identity provider's issuer there — the default (`lisovskyi-security-service`) will not match an external IdP.

### Full reference

```yaml
app:
  security:
    enabled: true                          # default: true — set to false to disable the entire starter
    allowed-origins:
      - "*"                                # default: ["*"]
    allowed-methods:
      - GET
      - POST
      - PUT
      - PATCH
      - DELETE
      - OPTIONS
    allowed-headers:
      - "*"
    allow-credentials: false               # default: false
    roles-from-claims: false               # default: false — also grant ROLE_<role> for each entry of the JWT's `roles` claim (see below)
    include-default-public-paths: true     # default: true — includes /auth/**, /error/**, /swagger-ui/**, /v3/api-docs/**
    public-paths:                          # additional public paths (merged with defaults when include-default-public-paths=true)
      - "/actuator/health"

    argon:                                 # Argon2id password hashing (defaults follow OWASP)
      memory: 19456                        # default: 19456 KiB (19 MiB)
      iterations: 2                        # default: 2
      parallelism: 1                       # default: 1
      salt-length: 16                      # default: 16 bytes
      hash-length: 32                      # default: 32 bytes

  jwt:
    private-key:                           # exactly one of private-key / public-key / jwks-uri
    previous-private-key:                  # optional — key rotation
    access-token-expiration: 900000        # default: 900000 ms (15 minutes)
    refresh-token-expiration: 604800000    # default: 604800000 ms (7 days)
    issuer: "lisovskyi-security-service"   # default; required `iss` of every accepted token

  cookie:
    access-token-name: "access_token"      # default
    refresh-token-name: "refresh_token"    # default
    access-token-path: "/"                 # default
    refresh-token-path: "/auth"            # default
    access-token-max-age: 900              # default: seconds
    refresh-token-max-age: 604800          # default: seconds
    domain:                                # optional — applied to access/refresh cookies when set, also when clearing them
    same-site: "Strict"                    # default
    secure: true                           # default
```

---

## Usage Examples

### 1. Implement `SecurityPrincipal`

Your `User` entity (or a dedicated `UserDetailsImpl`) must implement `SecurityPrincipal`:

```java
@Entity
public class User implements SecurityPrincipal {

    private Long id;
    private String email;
    private String password;
    private String role;      // e.g. "ADMIN" or "ROLE_USER"

    @Override
    public Long getId() { return id; }

    @Override
    public String getRole() { return role; }

    @Override
    public String getUsername() { return email; }

    @Override
    public String getPassword() { return password; }
}
```

### 2. Implement `UserByIdDetailsService`

```java
@Service
@RequiredArgsConstructor
public class UserService implements UserByIdDetailsService {

    private final UserRepository userRepository;

    @Override
    public SecurityPrincipal loadUserById(Long userId) {
        return userRepository.findById(userId)
                .orElseThrow(() -> new UsernameNotFoundException("User not found: " + userId));
    }
}
```

### 3. Issue tokens on login

```java
@RestController
@RequiredArgsConstructor
@RequestMapping("/auth")
public class AuthController {

    private final JwtService jwtService;
    private final CookieService cookieService;
    private final OpaqueTokenService opaqueTokenService;

    @PostMapping("/login")
    public ResponseEntity<Void> login(@RequestBody LoginRequest request,
                                      HttpServletResponse response) {
        User user = userService.authenticate(request);

        // Access token: a signed JWT. Refresh token: an opaque random string — store only its hash.
        cookieService.setAccessTokenCookie(response, jwtService.generateToken(user, Map.of()));
        String refreshToken = opaqueTokenService.generate();
        refreshTokenRepository.save(user, opaqueTokenService.hash(refreshToken));
        cookieService.setRefreshTokenCookie(response, refreshToken);

        return ResponseEntity.ok().build();
    }
}
```

### 4. Access the current user in a controller

```java
@GetMapping("/me")
public ResponseEntity<ProfileDto> getProfile(@CurrentUser User user) {
    return ResponseEntity.ok(profileService.getProfile(user));
}
```

### 5. Revoke a token on logout

```java
@PostMapping("/logout")
public ResponseEntity<Void> logout(@CurrentUser User user,
                                   HttpServletRequest request,
                                   HttpServletResponse response,
                                   JwtBlacklistService blacklistService,
                                   JwtService jwtService) {
    String token = extractTokenFromRequest(request);
    Instant expiration = jwtService.extractExpiration(token);
    blacklistService.addToBlacklist(token, expiration.toEpochMilli());

    cookieService.clearAccessTokenCookie(response);
    cookieService.clearRefreshTokenCookie(response);

    return ResponseEntity.noContent().build();
}
```

### 6. Extend the `SecurityFilterChain`

```java
@Bean
public SecurityFilterChainCustomizer myCustomizer() {
    return http -> http.authorizeHttpRequests(auth ->
            auth.requestMatchers("/admin/**").hasRole("ADMIN")
    );
}
```

---

## Roles from the JWT claim (`app.security.roles-from-claims`)

By default the authorities of an authenticated request come from the principal your
`UserByIdDetailsService` returns (`SecurityPrincipal.getRole()`). That is fine when that service can
look the user up and read a role. A service that has no user table — its principal is built from the
user id alone — has nothing to put there, so `@PreAuthorize("hasRole('OWNER')")` could never match.

Set `app.security.roles-from-claims: true` and `JwtAuthFilter` additionally grants `ROLE_<role>` for
every entry of the token's `roles` claim, on top of the principal's own authorities:

```yaml
app:
  security:
    roles-from-claims: true
```

- `["OWNER", "ADMIN"]` becomes `ROLE_OWNER`, `ROLE_ADMIN`; a value that already starts with `ROLE_` is kept as is.
- A missing claim, a claim that is not a list, and blank/null entries grant nothing (they never fail the request).
- Off by default, so existing services behave exactly as before.

---

## Changes in 2.1

- **GraalVM native image:** the starter registers the runtime hints for jjwt and for the in-memory blacklist, so the application starts without hints of its own.
- A principal that is disabled, locked or expired (`isEnabled()`, `isAccountNonLocked()`, `isAccountNonExpired()`, `isCredentialsNonExpired()`) is no longer authenticated by a JWT issued earlier.
- `SecurityPrincipal.getAuthorities()` returns nothing for a `null` or blank role instead of `ROLE_null`.
- Every issued token has a `jti` (yours is kept if you pass one). Before, two tokens for the same subject issued within one second were identical, so revoking one revoked both.
- A claim with a `null` value no longer fails parsing in `jwks-uri` mode.

---

## Migration to 2.0

Version 2.0.0 contains breaking changes:

| Change | What to do |
|---|---|
| `SecurityProperties`, `CookieProperties` and `JwtProperties` are records | Replace `getFoo()` / `isFoo()` with `foo()`; the setters are gone. Configuration keys are unchanged. |
| Default `PasswordEncoder` is Argon2id (was bcrypt) | Existing bcrypt hashes no longer match. Migrate with a `DelegatingPasswordEncoder` bean, or re-hash on next login. Tune with `app.security.argon.*`. |
| `app.security.bcrypt-strength` removed | Delete it; Spring Boot ignores unknown keys silently. |
| `app.cookie.http-only` removed | The token cookies are always `HttpOnly`. |
| Redis is no longer a transitive dependency | Add `spring-boot-starter-data-redis` yourself to keep the Redis-backed blacklist. |
| Issuer is enforced in `jwks-uri` mode too | Set `app.jwt.issuer` to the identity provider's issuer. |
| `UserByIdDetailsService` is mandatory | The application fails at startup without a bean implementing it. |
| `allow-credentials: true` with `allowed-origins: ["*"]` is rejected | List the exact origins (patterns such as `https://*.example.com` are allowed). |
| Java baseline is 17 | Consumers on JDK 17 or later can use the starter. |

---

## Known Limitations

- **`InMemoryJwtBlacklistService` is not distributed** — it stores revoked tokens in a local JVM heap, capped at 100,000 entries (oldest evicted first under pressure). In a multi-instance deployment, a token revoked on instance A is still accepted on instance B. Always provision Redis in production microservice environments (a `StringRedisTemplate` bean is all that is required for the Redis implementation to activate automatically).
- **JWT keys must be Base64-encoded RSA keys** — `private-key` is a Base64 PKCS#8 key, `public-key` a Base64 X.509 key (RSA, at least 2048 bits). PEM headers are not accepted. A malformed key fails startup with `Cannot load JWT private key` / `Cannot load JWT public key`.
- **Existing bcrypt hashes are not compatible** — passwords are now hashed with Argon2id, and the `app.security.bcrypt-strength` property was removed (Spring Boot ignores unknown keys silently). Users whose passwords were stored as bcrypt cannot log in with this encoder; define your own `PasswordEncoder` bean (for example a `DelegatingPasswordEncoder`) to migrate them gradually.
- **Access and refresh cookies are always `HttpOnly`** — it is not configurable, so a configuration mistake cannot expose the tokens to scripts. `app.cookie.http-only` no longer exists and is ignored if set.
- **CSRF applies to cookie-authenticated requests only** — requests carrying `Authorization: Bearer …` are exempt, as are the public paths. A revoked (blacklisted) token is treated as no authentication: public paths keep working, protected ones answer `401`.
- **401/403 without a `@ControllerAdvice`** — authentication and access-denied failures are first offered to your `HandlerExceptionResolver` (so a `@ControllerAdvice` can shape the body); if nothing handles them the starter answers with a plain `401`/`403`.
- **CORS** — `allow-credentials: true` cannot be combined with `allowed-origins` containing `*`; list exact origins or patterns such as `https://*.example.com`. The application fails at startup otherwise.
- **User ids are `Long`** — `SecurityPrincipal.getId()` and `UserByIdDetailsService.loadUserById(Long)` use `Long`, and the filter parses the token subject with `Long.parseLong`. UUID or other non-numeric subjects are not supported.
- **`UserByIdDetailsService` is required** — without a bean implementing it the application refuses to start (Spring reports the missing bean), instead of running with JWT authentication silently switched off.
- **`SecurityFilterChainCustomizer` is single-bean** — only one customizer bean is supported. If you need multiple customizations, combine them in a single lambda or define a composite.
- **Spring Boot version coupling** — built against Spring Boot 4.1.2 (Java 17 bytecode). If your consumer project uses an older BOM, version conflicts in Spring Security or JJWT transitive dependencies may arise.

---

## Testing

```bash
./gradlew build
```

- The Redis blacklist tests run against a real Redis started with Testcontainers, so **Docker must be running**. Without Docker those tests are skipped, not failed.
- The build targets Java 17 bytecode and compiles with JDK 25. To run the tests on another JDK:

  ```bash
  ./gradlew test -PtestJavaVersion=17      # or 21, 25
  ```

  The JDK has to be installed where Gradle can find it (or listed in `org.gradle.java.installations.paths`). CI runs the whole suite on JDK 17, 21 and 25.
- A JaCoCo report is written after every test run to `build/reports/jacoco/test/html/index.html` in each module. `./gradlew build` fails if a module drops below **80% line coverage**.

---

## Releasing

Releases go to Maven Central from GitHub Actions ([`release.yml`](.github/workflows/release.yml)); nothing is published from a laptop.

### One-time setup

1. **Namespace.** Verify `io.github.lisovskyi-arsenii` in the [Central Portal](https://central.sonatype.com) and generate a user token (*Account → Generate User Token*).
2. **PGP key.** Create a signing key, publish its **public** part to a keyserver (for example `keys.openpgp.org`; Central checks signatures against it) and export the **private** part:

   ```bash
   gpg --armor --export-secret-keys <KEY_ID>
   ```
3. **Environment.** In the repository open *Settings → Environments*, create `maven-central`, add yourself as a required reviewer, under *Deployment branches and tags* allow only the tag pattern `v*`, and store these four secrets **in that environment**:

   | Secret | Value |
   |---|---|
   | `MAVEN_CENTRAL_USERNAME` | the Central Portal token's username |
   | `MAVEN_CENTRAL_PASSWORD` | the Central Portal token's password |
   | `SIGNING_IN_MEMORY_KEY` | the armored private key from above |
   | `SIGNING_IN_MEMORY_KEY_PASSWORD` | the key's passphrase (leave it unset only if the key has none; GitHub cannot store an empty secret) |

### Making a release

1. Set `version` in `gradle.properties` (no `-SNAPSHOT`) and merge it to `main`.
2. Tag and push: `git tag v2.0.0 && git push origin v2.0.0`.
3. Approve the run in the `maven-central` environment.

The workflow refuses to continue unless the tag equals the version in `gradle.properties` and points at a commit on `main`, then runs the whole test suite, checks that the secrets exist, and uploads the signed artifacts. By default you confirm the release by hand in the Central Portal; set the repository variable `MAVEN_CENTRAL_AUTO_RELEASE` to `true` to release automatically as well. **A published version cannot be deleted or replaced** — a mistake means a new version.

To try the publishing part without credentials, `./gradlew publishToMavenLocal` builds and installs everything into your local Maven repository (unsigned unless a signing key is configured).

---

## Contributing

Contributions are welcome!

1. Fork the repository and create your feature branch from `main`.
2. Make sure the project builds and tests pass: `./gradlew build`.
3. For security-related changes, include a brief threat-model justification in the PR description.
4. Keep code style consistent with the existing conventions (records with `@DefaultValue` for configuration properties, `@ConditionalOnMissingBean` for beans the application may replace).
5. Open a pull request describing what you changed and why.

---

## License

This project is licensed under the **Apache License 2.0** — see the [LICENSE](LICENSE) file for details.

Key points of Apache 2.0:
- ✅ Free to use, modify, and distribute
- ✅ Can be used in commercial and proprietary projects
- ✅ Patent grant — contributors grant users a license to any patents covering the contribution
- ✅ Must preserve copyright and license notices
- ✅ Changes to the source must be stated
