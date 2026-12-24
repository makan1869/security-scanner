# security-scanner

[![CI](https://github.com/makan1869/security-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/makan1869/security-scanner/actions/workflows/ci.yml)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.makan1869/security-scanner-all)](https://central.sonatype.com/namespace/io.github.makan1869)

[detekt 2](https://detekt.dev) rule sets that scan Kotlin code for issues from the
[OWASP Top 10 (2025)](https://owasp.org/Top10/2025/), with dedicated rule sets for
**Spring Framework / Spring Boot / Spring Security** and **Quarkus**.

Inspired by [kotlin-security-scanner](https://github.com/JasminGuberinic/kotlin-security-scanner),
written from scratch for detekt 2.

## Modules

| Artifact | Rule set id | Covers |
| --- | --- | --- |
| `security-scanner-core` | `security-scanner-core` | Plain Kotlin / JVM code: JDK crypto and TLS, JDBC/JPA, XML parsers, deserialization, JWT libraries, logging, Gradle build scripts. No framework knowledge. |
| `security-scanner-spring` | `security-scanner-spring` | Spring Security configuration (chained, lambda and Kotlin DSL styles), Spring MVC / WebFlux handlers, `JdbcTemplate`/`JdbcClient`, SpEL, Spring LDAP, Spring Session, Spring Security Crypto. |
| `security-scanner-quarkus` | `security-scanner-quarkus` | Quarkus REST / JAX-RS resources, Quarkus Security, Panache and the reactive SQL client, Qute, MicroProfile Config. |
| `security-scanner-all` | | All of the above. |

`security-scanner-spring` and `security-scanner-quarkus` depend on `security-scanner-core`, so
adding either one also brings in the core rule set. Where a framework rule and a core rule check
the same kind of issue they share a name (e.g. `SqlInjection`) and cover disjoint APIs, so code is
never reported twice.

## Usage

Requires detekt `2.0.0-alpha.8`. detekt 2 is still in alpha and its rule API can change between
alphas, so each release of this plugin targets one specific detekt version.

```kotlin
// build.gradle.kts
plugins {
  id("dev.detekt") version "2.0.0-alpha.8"
}

dependencies {
  // Pick one:
  detektPlugins("io.github.makan1869:security-scanner-spring:0.1.0")   // Spring (+ core)
  detektPlugins("io.github.makan1869:security-scanner-quarkus:0.1.0")  // Quarkus (+ core)
  detektPlugins("io.github.makan1869:security-scanner-core:0.1.0")     // framework-free Kotlin
  detektPlugins("io.github.makan1869:security-scanner-all:0.1.0")      // everything
}
```

All rules are active by default; each module ships its defaults in its own `config/config.yml`.
Override them in your `detekt.yml` per rule set:

```yaml
security-scanner-core:
  HardcodedSecret:
    excludes: ['**/test/**', '**/fixtures/**']
security-scanner-spring:
  MissingRequestBodyValidation:
    active: false
security-scanner-quarkus:
  UnsecuredMutatingEndpoint:
    active: false
```

Findings are prefixed with their OWASP category, e.g.
`[A01:2025] CSRF protection is disabled; ...`, and link to the category page. Suppress a finding
with `@Suppress("RuleName")`, or `@Suppress("security-scanner-spring:RuleName")` to target one
rule set.

The supply-chain rules in core analyse Gradle Kotlin DSL build scripts; include them in detekt's
sources:

```kotlin
detekt {
  source.from(files("build.gradle.kts", "settings.gradle.kts"))
}
```

## Rules

### security-scanner-core

<!-- RULES:core -->

16 rules, all active by default ([defaults](security-scanner-core/src/main/resources/config/config.yml)).

| OWASP | Rule | Detects |
| --- | --- | --- |
| A02 Security Misconfiguration | [`InsecureCookie`](security-scanner-core/src/main/kotlin/nl/makan1869/securityscanner/core/misconfiguration/InsecureCookie.kt) | Cookies should be created with the Secure and HttpOnly attributes. |
| A03 Software Supply Chain Failures | [`DynamicDependencyVersion`](security-scanner-core/src/main/kotlin/nl/makan1869/securityscanner/core/supplychain/DynamicDependencyVersion.kt) | Dependencies should use a fixed version, not a dynamic one. |
| A03 Software Supply Chain Failures | [`InsecureDependencyRepository`](security-scanner-core/src/main/kotlin/nl/makan1869/securityscanner/core/supplychain/InsecureDependencyRepository.kt) | Dependency repositories should be accessed over HTTPS. |
| A04 Cryptographic Failures | [`HardcodedSecret`](security-scanner-core/src/main/kotlin/nl/makan1869/securityscanner/core/cryptography/HardcodedSecret.kt) | Secrets must not be hardcoded in source code. |
| A04 Cryptographic Failures | [`InsecureRandomForSecurity`](security-scanner-core/src/main/kotlin/nl/makan1869/securityscanner/core/cryptography/InsecureRandomForSecurity.kt) | Security-sensitive values must use SecureRandom, not predictable generators. |
| A04 Cryptographic Failures | [`TrustAllCertificates`](security-scanner-core/src/main/kotlin/nl/makan1869/securityscanner/core/cryptography/TrustAllCertificates.kt) | TLS certificate validation must not be disabled. |
| A04 Cryptographic Failures | [`WeakCipher`](security-scanner-core/src/main/kotlin/nl/makan1869/securityscanner/core/cryptography/WeakCipher.kt) | Weak ciphers, ECB mode and static IVs must not be used. |
| A04 Cryptographic Failures | [`WeakHashAlgorithm`](security-scanner-core/src/main/kotlin/nl/makan1869/securityscanner/core/cryptography/WeakHashAlgorithm.kt) | Weak hash algorithms (MD2, MD5, SHA-1) must not be used. |
| A05 Injection | [`CommandInjection`](security-scanner-core/src/main/kotlin/nl/makan1869/securityscanner/core/injection/CommandInjection.kt) | OS commands should not be built from input. |
| A05 Injection | [`LdapInjection`](security-scanner-core/src/main/kotlin/nl/makan1869/securityscanner/core/injection/LdapInjection.kt) | LDAP filters should not be built from input. |
| A05 Injection | [`SqlInjection`](security-scanner-core/src/main/kotlin/nl/makan1869/securityscanner/core/injection/SqlInjection.kt) | SQL queries should not be built from dynamic strings. |
| A05 Injection | [`XxeVulnerableXmlParser`](security-scanner-core/src/main/kotlin/nl/makan1869/securityscanner/core/injection/XxeVulnerableXmlParser.kt) | XML parsers should be hardened against XXE. |
| A07 Authentication Failures | [`JwtSignatureNotVerified`](security-scanner-core/src/main/kotlin/nl/makan1869/securityscanner/core/authentication/JwtSignatureNotVerified.kt) | JSON Web Tokens should not be accepted without signature verification. |
| A08 Software or Data Integrity Failures | [`UnsafeDeserialization`](security-scanner-core/src/main/kotlin/nl/makan1869/securityscanner/core/integrity/UnsafeDeserialization.kt) | Untrusted data should not be deserialized into arbitrary types. |
| A09 Security Logging and Alerting Failures | [`SensitiveDataLogged`](security-scanner-core/src/main/kotlin/nl/makan1869/securityscanner/core/logging/SensitiveDataLogged.kt) | Sensitive data should not be written to logs. |
| A10 Mishandling of Exceptional Conditions | [`FailOpenSecurityCheck`](security-scanner-core/src/main/kotlin/nl/makan1869/securityscanner/core/exceptions/FailOpenSecurityCheck.kt) | Security failures should not be swallowed; fail closed. |

### security-scanner-spring

<!-- RULES:spring -->

26 rules, all active by default ([defaults](security-scanner-spring/src/main/resources/config/config.yml)).

| OWASP | Rule | Detects |
| --- | --- | --- |
| A01 Broken Access Control | [`CorsAllowsAnyOrigin`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/accesscontrol/CorsAllowsAnyOrigin.kt) | CORS should not allow any origin. |
| A01 Broken Access Control | [`CsrfProtectionDisabled`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/accesscontrol/CsrfProtectionDisabled.kt) | CSRF protection should not be disabled. |
| A01 Broken Access Control | [`OpenRedirect`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/accesscontrol/OpenRedirect.kt) | Redirect targets should not come from user input. |
| A01 Broken Access Control | [`PathTraversal`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/accesscontrol/PathTraversal.kt) | File paths should not be built from user input. |
| A01 Broken Access Control | [`PermitAllOnAnyRequest`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/accesscontrol/PermitAllOnAnyRequest.kt) | Authorization should not permit all requests. |
| A02 Security Misconfiguration | [`ActuatorEndpointsPubliclyExposed`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/misconfiguration/ActuatorEndpointsPubliclyExposed.kt) | Actuator endpoints should not be publicly accessible. |
| A02 Security Misconfiguration | [`InsecureCookie`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/misconfiguration/InsecureCookie.kt) | Cookies should be created with the Secure and HttpOnly attributes. |
| A02 Security Misconfiguration | [`SecurityHeadersDisabled`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/misconfiguration/SecurityHeadersDisabled.kt) | Spring Security's default response headers should not be disabled. |
| A02 Security Misconfiguration | [`SpringSecurityDebugEnabled`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/misconfiguration/SpringSecurityDebugEnabled.kt) | Spring Security debug mode should not be enabled. |
| A02 Security Misconfiguration | [`WebSecurityIgnoring`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/misconfiguration/WebSecurityIgnoring.kt) | WebSecurity.ignoring() should not be used to skip the security filter chain. |
| A04 Cryptographic Failures | [`HardcodedSecret`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/cryptography/HardcodedSecret.kt) | Secrets must not be hardcoded in source code. |
| A04 Cryptographic Failures | [`WeakCipher`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/cryptography/WeakCipher.kt) | Weak ciphers, ECB mode and static IVs must not be used. |
| A04 Cryptographic Failures | [`WeakHashAlgorithm`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/cryptography/WeakHashAlgorithm.kt) | Weak hash algorithms (MD2, MD5, SHA-1) must not be used. |
| A04 Cryptographic Failures | [`WeakPasswordEncoder`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/cryptography/WeakPasswordEncoder.kt) | Password encoders must be strong, adaptive hashes. |
| A05 Injection | [`LdapInjection`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/injection/LdapInjection.kt) | LDAP filters should not be built from input. |
| A05 Injection | [`ReflectedXss`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/injection/ReflectedXss.kt) | Request input should be escaped in HTML output. |
| A05 Injection | [`SpelInjection`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/injection/SpelInjection.kt) | SpEL expressions should not be built from input. |
| A05 Injection | [`SqlInjection`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/injection/SqlInjection.kt) | SQL queries should not be built from dynamic strings. |
| A06 Insecure Design | [`MissingRequestBodyValidation`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/design/MissingRequestBodyValidation.kt) | Request body and model attribute parameters should be validated. |
| A07 Authentication Failures | [`HardcodedInMemoryUser`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/authentication/HardcodedInMemoryUser.kt) | Users should not be defined with hard-coded passwords. |
| A07 Authentication Failures | [`HardcodedRememberMeKey`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/authentication/HardcodedRememberMeKey.kt) | Remember-me keys should not be hard-coded. |
| A07 Authentication Failures | [`SessionFixationProtectionDisabled`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/authentication/SessionFixationProtectionDisabled.kt) | Session fixation protection should not be disabled. |
| A08 Software or Data Integrity Failures | [`UnsafeDeserialization`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/integrity/UnsafeDeserialization.kt) | Untrusted data should not be deserialized into arbitrary types. |
| A09 Security Logging and Alerting Failures | [`LogInjection`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/logging/LogInjection.kt) | User input should not be interpolated into log messages. |
| A10 Mishandling of Exceptional Conditions | [`ExceptionDetailsExposed`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/exceptions/ExceptionDetailsExposed.kt) | Exception details should not be exposed to clients. |
| A10 Mishandling of Exceptional Conditions | [`FailOpenSecurityCheck`](security-scanner-spring/src/main/kotlin/nl/makan1869/securityscanner/spring/exceptions/FailOpenSecurityCheck.kt) | Security failures should not be swallowed; fail closed. |

### security-scanner-quarkus

<!-- RULES:quarkus -->

12 rules, all active by default ([defaults](security-scanner-quarkus/src/main/resources/config/config.yml)).

| OWASP | Rule | Detects |
| --- | --- | --- |
| A01 Broken Access Control | [`OpenRedirect`](security-scanner-quarkus/src/main/kotlin/nl/makan1869/securityscanner/quarkus/accesscontrol/OpenRedirect.kt) | Redirect targets should not come from user input. |
| A01 Broken Access Control | [`PathTraversal`](security-scanner-quarkus/src/main/kotlin/nl/makan1869/securityscanner/quarkus/accesscontrol/PathTraversal.kt) | File paths should not be built from user input. |
| A01 Broken Access Control | [`UnsecuredMutatingEndpoint`](security-scanner-quarkus/src/main/kotlin/nl/makan1869/securityscanner/quarkus/accesscontrol/UnsecuredMutatingEndpoint.kt) | State-changing endpoints should have a security annotation. |
| A02 Security Misconfiguration | [`TestSecurityInProductionCode`](security-scanner-quarkus/src/main/kotlin/nl/makan1869/securityscanner/quarkus/misconfiguration/TestSecurityInProductionCode.kt) | @TestSecurity must not be used in production code. |
| A04 Cryptographic Failures | [`HardcodedSecret`](security-scanner-quarkus/src/main/kotlin/nl/makan1869/securityscanner/quarkus/cryptography/HardcodedSecret.kt) | Secrets must not be hardcoded in source code. |
| A04 Cryptographic Failures | [`WeakPasswordStorage`](security-scanner-quarkus/src/main/kotlin/nl/makan1869/securityscanner/quarkus/cryptography/WeakPasswordStorage.kt) | Passwords must be stored as strong, adaptive hashes. |
| A05 Injection | [`QuteTemplateInjection`](security-scanner-quarkus/src/main/kotlin/nl/makan1869/securityscanner/quarkus/injection/QuteTemplateInjection.kt) | Qute templates should not be built from dynamic content. |
| A05 Injection | [`ReflectedXss`](security-scanner-quarkus/src/main/kotlin/nl/makan1869/securityscanner/quarkus/injection/ReflectedXss.kt) | Request input should be escaped in HTML output. |
| A05 Injection | [`SqlInjection`](security-scanner-quarkus/src/main/kotlin/nl/makan1869/securityscanner/quarkus/injection/SqlInjection.kt) | SQL queries should not be built from dynamic strings. |
| A06 Insecure Design | [`MissingRequestBodyValidation`](security-scanner-quarkus/src/main/kotlin/nl/makan1869/securityscanner/quarkus/design/MissingRequestBodyValidation.kt) | Request body and bean parameters should be validated. |
| A09 Security Logging and Alerting Failures | [`LogInjection`](security-scanner-quarkus/src/main/kotlin/nl/makan1869/securityscanner/quarkus/logging/LogInjection.kt) | User input should not be interpolated into log messages. |
| A10 Mishandling of Exceptional Conditions | [`ExceptionDetailsExposed`](security-scanner-quarkus/src/main/kotlin/nl/makan1869/securityscanner/quarkus/exceptions/ExceptionDetailsExposed.kt) | Exception details should not be exposed to clients. |

## Limitations

The rules work on the Kotlin PSI only (no type resolution), so they match on simple names and
local, single-function data flow. That keeps them fast and usable without a compile classpath, at
the cost of some false negatives (e.g. tainted values passed through other functions) and possible
false positives on unrelated APIs with the same names. Suppress a finding with
`@Suppress("RuleName")` and a comment explaining why it is safe.

## Development

```shell
./gradlew ktfmtFormat   # format with ktfmt
./gradlew check         # ktfmt check + detekt (all rule sets) + tests, for every module
```

- `build-logic/` holds the convention plugins (`securityscanner.kotlin`, `securityscanner.rules`,
  `securityscanner.publishing`, `securityscanner.rules-publishing`).
- The project's own code is governed by detekt with every built-in rule set active
  (`allRules = true`, plus the `ruleauthors` and `libraries` rule sets); deviations are listed with
  a reason in [`config/detekt/detekt.yml`](config/detekt/detekt.yml). Formatting is owned by
  [ktfmt](https://github.com/facebook/ktfmt).
- [`architecture-rules/`](architecture-rules) is an unpublished detekt rule set applied to this
  build itself. Its `ModuleDependency` rule fails the build when a module depends on, or imports
  from, any module other than `security-scanner-core` (only `security-scanner-all` may depend on
  everything). It checks both the modules' `build.gradle.kts` and their sources.
- Shared code lives in `security-scanner-core`: `SecurityRule`, `OwaspCategory` and the PSI helpers
  in `nl.makan1869.securityscanner.psi`, which are public but marked `@InternalSecurityScannerApi`
  (not a stable API).
- Each module's `SecurityScanner*ProviderTest` keeps its provider and `config.yml` in sync.

Releases are published to Maven Central from a git tag; see [RELEASING.md](RELEASING.md).

## License

[Apache License 2.0](LICENSE)
