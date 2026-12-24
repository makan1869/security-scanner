# security-scanner

[![CI](https://github.com/makan1869/security-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/makan1869/security-scanner/actions/workflows/ci.yml)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.makan1869/security-scanner)](https://central.sonatype.com/artifact/io.github.makan1869/security-scanner)

A [detekt 2](https://detekt.dev) rule set that scans Kotlin **Spring Framework / Spring Boot** code
for issues from the [OWASP Top 10 (2025)](https://owasp.org/Top10/2025/).

The rules understand the idioms used in Spring applications: the classic chained `HttpSecurity`
style, the lambda style, and the Spring Security Kotlin DSL (`http { ... }`), Spring MVC/WebFlux
request handlers (`@GetMapping`, `@RequestParam`, ...), `JdbcTemplate`/`JdbcClient`/JPA, SpEL,
Spring LDAP, Jackson, Spring Session and more. Rules for supply-chain issues run on Gradle Kotlin
DSL build scripts (`*.gradle.kts`).

Inspired by [kotlin-security-scanner](https://github.com/JasminGuberinic/kotlin-security-scanner),
written from scratch for detekt 2 with a Spring focus.

## Usage

Requires detekt `2.0.0-alpha.8`. detekt 2 is still in alpha and its rule API can change between
alphas, so each release of this plugin targets one specific detekt version.

```kotlin
// build.gradle.kts
plugins {
  id("dev.detekt") version "2.0.0-alpha.8"
}

dependencies {
  detektPlugins("io.github.makan1869:security-scanner:0.1.0")
}
```

All rules are active by default (see [`config.yml`](src/main/resources/config/config.yml)). Override
them in your `detekt.yml`:

```yaml
security-scanner:
  WeakCipher:
    active: true
  LogInjection:
    active: false
```

Findings are prefixed with their OWASP category, e.g.
`[A01:2025] CSRF protection is disabled; ...`, and link to the category page.

To also scan build scripts, include them in detekt's sources:

```kotlin
detekt {
  source.from(files("build.gradle.kts", "settings.gradle.kts"))
}
```

## Rules

34 rules, all active by default:

### A01:2025 Broken Access Control

| Rule | Detects |
| --- | --- |
| [`CsrfProtectionDisabled`](src/main/kotlin/nl/makan1869/securityscanner/rules/accesscontrol/CsrfProtectionDisabled.kt) | CSRF protection should not be disabled. |
| [`PermitAllOnAnyRequest`](src/main/kotlin/nl/makan1869/securityscanner/rules/accesscontrol/PermitAllOnAnyRequest.kt) | Authorization should not permit all requests. |
| [`CorsAllowsAnyOrigin`](src/main/kotlin/nl/makan1869/securityscanner/rules/accesscontrol/CorsAllowsAnyOrigin.kt) | CORS should not allow any origin. |
| [`PathTraversal`](src/main/kotlin/nl/makan1869/securityscanner/rules/accesscontrol/PathTraversal.kt) | File paths should not be built from user input. |
| [`OpenRedirect`](src/main/kotlin/nl/makan1869/securityscanner/rules/accesscontrol/OpenRedirect.kt) | Redirect targets should not come from user input. |

### A02:2025 Security Misconfiguration

| Rule | Detects |
| --- | --- |
| [`SpringSecurityDebugEnabled`](src/main/kotlin/nl/makan1869/securityscanner/rules/misconfiguration/SpringSecurityDebugEnabled.kt) | Spring Security debug mode should not be enabled. |
| [`SecurityHeadersDisabled`](src/main/kotlin/nl/makan1869/securityscanner/rules/misconfiguration/SecurityHeadersDisabled.kt) | Spring Security's default response headers should not be disabled. |
| [`WebSecurityIgnoring`](src/main/kotlin/nl/makan1869/securityscanner/rules/misconfiguration/WebSecurityIgnoring.kt) | WebSecurity.ignoring() should not be used to skip the security filter chain. |
| [`ActuatorEndpointsPubliclyExposed`](src/main/kotlin/nl/makan1869/securityscanner/rules/misconfiguration/ActuatorEndpointsPubliclyExposed.kt) | Actuator endpoints should not be publicly accessible. |
| [`InsecureCookie`](src/main/kotlin/nl/makan1869/securityscanner/rules/misconfiguration/InsecureCookie.kt) | Cookies should be created with the Secure and HttpOnly attributes. |

### A03:2025 Software Supply Chain Failures

| Rule | Detects |
| --- | --- |
| [`InsecureDependencyRepository`](src/main/kotlin/nl/makan1869/securityscanner/rules/supplychain/InsecureDependencyRepository.kt) | Dependency repositories should be accessed over HTTPS. |
| [`DynamicDependencyVersion`](src/main/kotlin/nl/makan1869/securityscanner/rules/supplychain/DynamicDependencyVersion.kt) | Dependencies should use a fixed version, not a dynamic one. |

### A04:2025 Cryptographic Failures

| Rule | Detects |
| --- | --- |
| [`WeakPasswordEncoder`](src/main/kotlin/nl/makan1869/securityscanner/rules/cryptography/WeakPasswordEncoder.kt) | Password encoders must be strong, adaptive hashes. |
| [`WeakHashAlgorithm`](src/main/kotlin/nl/makan1869/securityscanner/rules/cryptography/WeakHashAlgorithm.kt) | Weak hash algorithms (MD2, MD5, SHA-1) must not be used. |
| [`WeakCipher`](src/main/kotlin/nl/makan1869/securityscanner/rules/cryptography/WeakCipher.kt) | Weak ciphers, ECB mode and static IVs must not be used. |
| [`HardcodedSecret`](src/main/kotlin/nl/makan1869/securityscanner/rules/cryptography/HardcodedSecret.kt) | Secrets must not be hardcoded in source code. |
| [`TrustAllCertificates`](src/main/kotlin/nl/makan1869/securityscanner/rules/cryptography/TrustAllCertificates.kt) | TLS certificate validation must not be disabled. |
| [`InsecureRandomForSecurity`](src/main/kotlin/nl/makan1869/securityscanner/rules/cryptography/InsecureRandomForSecurity.kt) | Security-sensitive values must use SecureRandom, not predictable generators. |

### A05:2025 Injection

| Rule | Detects |
| --- | --- |
| [`SqlInjection`](src/main/kotlin/nl/makan1869/securityscanner/rules/injection/SqlInjection.kt) | SQL queries should not be built from dynamic strings. |
| [`SpelInjection`](src/main/kotlin/nl/makan1869/securityscanner/rules/injection/SpelInjection.kt) | SpEL expressions should not be built from input. |
| [`CommandInjection`](src/main/kotlin/nl/makan1869/securityscanner/rules/injection/CommandInjection.kt) | OS commands should not be built from input. |
| [`LdapInjection`](src/main/kotlin/nl/makan1869/securityscanner/rules/injection/LdapInjection.kt) | LDAP filters should not be built from input. |
| [`XxeVulnerableXmlParser`](src/main/kotlin/nl/makan1869/securityscanner/rules/injection/XxeVulnerableXmlParser.kt) | XML parsers should be hardened against XXE. |
| [`ReflectedXss`](src/main/kotlin/nl/makan1869/securityscanner/rules/injection/ReflectedXss.kt) | Request input should be escaped in HTML output. |

### A06:2025 Insecure Design

| Rule | Detects |
| --- | --- |
| [`MissingRequestBodyValidation`](src/main/kotlin/nl/makan1869/securityscanner/rules/design/MissingRequestBodyValidation.kt) | Request body and model attribute parameters should be validated. |

### A07:2025 Authentication Failures

| Rule | Detects |
| --- | --- |
| [`JwtSignatureNotVerified`](src/main/kotlin/nl/makan1869/securityscanner/rules/authentication/JwtSignatureNotVerified.kt) | JSON Web Tokens should not be accepted without signature verification. |
| [`SessionFixationProtectionDisabled`](src/main/kotlin/nl/makan1869/securityscanner/rules/authentication/SessionFixationProtectionDisabled.kt) | Session fixation protection should not be disabled. |
| [`HardcodedInMemoryUser`](src/main/kotlin/nl/makan1869/securityscanner/rules/authentication/HardcodedInMemoryUser.kt) | Users should not be defined with hard-coded passwords. |
| [`HardcodedRememberMeKey`](src/main/kotlin/nl/makan1869/securityscanner/rules/authentication/HardcodedRememberMeKey.kt) | Remember-me keys should not be hard-coded. |

### A08:2025 Software or Data Integrity Failures

| Rule | Detects |
| --- | --- |
| [`UnsafeDeserialization`](src/main/kotlin/nl/makan1869/securityscanner/rules/integrity/UnsafeDeserialization.kt) | Untrusted data should not be deserialized into arbitrary types. |

### A09:2025 Security Logging and Alerting Failures

| Rule | Detects |
| --- | --- |
| [`SensitiveDataLogged`](src/main/kotlin/nl/makan1869/securityscanner/rules/logging/SensitiveDataLogged.kt) | Sensitive data should not be written to logs. |
| [`LogInjection`](src/main/kotlin/nl/makan1869/securityscanner/rules/logging/LogInjection.kt) | User input should not be interpolated into log messages. |

### A10:2025 Mishandling of Exceptional Conditions

| Rule | Detects |
| --- | --- |
| [`ExceptionDetailsExposed`](src/main/kotlin/nl/makan1869/securityscanner/rules/exceptions/ExceptionDetailsExposed.kt) | Exception details should not be exposed to clients. |
| [`FailOpenSecurityCheck`](src/main/kotlin/nl/makan1869/securityscanner/rules/exceptions/FailOpenSecurityCheck.kt) | Security failures should not be swallowed; fail closed. |

## Limitations

The rules work on the Kotlin PSI only (no type resolution), so they match on simple names and
local, single-function data flow. That keeps them fast and usable without a compile classpath, at
the cost of some false negatives (e.g. tainted values passed through other functions) and possible
false positives on unrelated APIs with the same names. Suppress a finding with
`@Suppress("RuleName")` and a comment explaining why it is safe.

## Development

```shell
./gradlew ktfmtFormat   # format with ktfmt
./gradlew check         # ktfmt check + detekt (all rule sets) + tests
```

The project's own code is governed by detekt with every built-in rule set active
(`allRules = true`, plus the `ruleauthors` and `libraries` rule sets); deviations are listed with a
reason in [`config/detekt/detekt.yml`](config/detekt/detekt.yml). Formatting is owned by
[ktfmt](https://github.com/facebook/ktfmt).

Rules live in `nl.makan1869.securityscanner.rules.<category>`, extend
[`SecurityRule`](src/main/kotlin/nl/makan1869/securityscanner/SecurityRule.kt) and are registered in
[`SecurityScannerProvider`](src/main/kotlin/nl/makan1869/securityscanner/SecurityScannerProvider.kt)
and [`config.yml`](src/main/resources/config/config.yml); `SecurityScannerProviderTest` keeps the two
in sync.

Releases are published to Maven Central from a git tag; see [RELEASING.md](RELEASING.md).

## License

[Apache License 2.0](LICENSE)
