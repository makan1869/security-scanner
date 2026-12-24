# security-scanner-core

OWASP Top 10 checks for plain Kotlin / JVM code. The rules know the JDK and widely used libraries,
but no application framework:

- JDK cryptography and TLS: `MessageDigest`, `Cipher`, `SecretKeySpec`, `SecureRandom`, trust
  managers and hostname verifiers (also Apache HttpClient, OkHttp and Netty helpers).
- JDBC, JPA / Hibernate and jOOQ queries; OS commands; JNDI LDAP; XML parsers (XXE).
- Deserialization: `ObjectInputStream`, `XMLDecoder`, XStream, Jackson default typing, snakeyaml,
  Kryo.
- JWT libraries: jjwt, auth0 java-jwt, Nimbus JOSE.
- Logging of sensitive data, and security exceptions that are swallowed.
- Gradle Kotlin DSL build scripts: insecure repositories and dynamic dependency versions.

**Rules:** [rules.md](rules.md) &middot; rule set id: `security-scanner-core`

## Installation

```kotlin
// build.gradle.kts
plugins {
  id("dev.detekt") version "2.0.0-alpha.8"
}

dependencies {
  detektPlugins("io.github.makan1869:security-scanner-core:0.1.0")
}
```

Using Spring or Quarkus? Add [`security-scanner-spring`](../security-scanner-spring/README.md) or
[`security-scanner-quarkus`](../security-scanner-quarkus/README.md) instead; both include this
module.

## Configuration

Every rule is active by default. Change only what you need in your `detekt.yml`:

```yaml
security-scanner-core:
  HardcodedSecret:
    # Default excludes cover test sources; extend them for your fixtures.
    excludes: ['**/test/**', '**/testFixtures/**', '**/fixtures/**']
    # Names (of properties, variables, parameters) that denote a secret.
    secretNamePattern: '(?i).*(password|secret|token|apikey|privatekey|credential).*'
  InsecureRandomForSecurity:
    securitySensitiveNamePattern: '(?i).*(token|password|secret|nonce|salt|otp).*'
  SqlInjection:
    # Add your own data-access helpers that take SQL as the first argument.
    sinkMethods: ['execute', 'executeQuery', 'executeUpdate', 'prepareStatement', 'createQuery', 'createNativeQuery', 'runSql']
  DynamicDependencyVersion:
    active: false
```

All options and their defaults are listed per rule in [rules.md](rules.md).

## Scanning build scripts

`InsecureDependencyRepository` and `DynamicDependencyVersion` analyse Gradle Kotlin DSL build
scripts. detekt only looks at `src/` by default, so add the scripts to its sources:

```kotlin
detekt {
  source.from(files("build.gradle.kts", "settings.gradle.kts"))
}
```

In a multi-project build, add each project's `build.gradle.kts` the same way.

## Notes

- `HardcodedSecret` only reports literal values assigned to names that look like secrets; it never
  prints the value. Placeholders such as `"${DB_PASSWORD}"` and blank strings are ignored.
- `SensitiveDataLogged` ignores values that are visibly masked (`mask(...)`, `redact(...)`,
  `hash(...)`) and only reads like `password.length`.
- `FailOpenSecurityCheck` treats a `catch` as fail-closed when it throws, returns something other
  than `true`, or sets an error status; configure the exception types with `exceptionTypes`.
