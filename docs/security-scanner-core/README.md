# security-scanner-core

OWASP Top 10 checks for plain Kotlin or JVM code. The rules know the JDK and common libraries.
They do not know application frameworks:

- JDK cryptography: `MessageDigest`, `Cipher`, `SecretKeySpec`, `SecureRandom`, key sizes, PBKDF2
  and BCrypt parameters, hardcoded secrets and keys, and comparisons of MAC values.
- TLS: weak protocols and cipher suites, trust managers and hostname verifiers (also Apache
  HttpClient, OkHttp, Netty and Vert.x), gRPC channels without TLS, and database URLs without TLS.
- Injection: JDBC, JPA, Hibernate, jOOQ, Querydsl, Exposed and Cassandra queries; MongoDB and
  Elasticsearch queries; OS commands; JNDI LDAP; XPath; template engines (FreeMarker, Velocity,
  Handlebars, Pebble, Jinjava); script engines, Groovy, EL, MVEL and OGNL; Bean Validation messages.
- XML parsers (XXE), JAXB, and archive extraction (zip slip).
- Deserialization: `ObjectInputStream`, `XMLDecoder`, XStream, Jackson default typing, snakeyaml,
  Kryo.
- JWT libraries (jjwt, auth0 java-jwt, Nimbus JOSE), SAML libraries, sessions and cookies of the
  Servlet API, and CORS headers that the code sets.
- Logs of sensitive data and of whole requests, and security exceptions that the code ignores.
- Gradle Kotlin DSL build scripts: insecure repositories, remote scripts and dynamic versions.

**Rules:** [rules](../rules/README.md#security-scanner-core) &middot; rule set id: `security-scanner-core`

## Installation

```kotlin
// build.gradle.kts
plugins {
  id("dev.detekt") version "2.0.0-alpha.8"
}

dependencies {
  detektPlugins("io.github.makan1869:security-scanner-core:0.0.2")
}
```

If you use Spring or Quarkus, add [`security-scanner-spring`](../security-scanner-spring/README.md)
or [`security-scanner-quarkus`](../security-scanner-quarkus/README.md) and not this module. Both
include this module.

## Configuration

Every rule is active by default. In your `detekt.yml`, change only what you need:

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

All options and their defaults are listed per rule in [rules](../rules/README.md#security-scanner-core).

## Scanning build scripts

`InsecureDependencyRepository` and `DynamicDependencyVersion` analyse Gradle Kotlin DSL build
scripts. By default, detekt examines only `src/`. Add the scripts to its sources:

```kotlin
detekt {
  source.from(files("build.gradle.kts", "settings.gradle.kts"))
}
```

In a build with more than one project, add the `build.gradle.kts` of each project in the same way.

## Notes

- `HardcodedSecret` reports only literal values that the code assigns to names that look like
  secrets. It does not show the value. It ignores placeholders such as `"${DB_PASSWORD}"` and
  blank strings.
- `SensitiveDataLogged` ignores values that code masks in a visible way (`mask(...)`,
  `redact(...)`, `hash(...)`). It also ignores reads such as `password.length`.
- `FailOpenSecurityCheck` treats a `catch` as fail-closed when it throws, returns a value other
  than `true`, or sets an error status. To set the exception types, use `exceptionTypes`.
