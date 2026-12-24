# security-scanner

[![CI](https://github.com/makan1869/security-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/makan1869/security-scanner/actions/workflows/ci.yml)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.makan1869/security-scanner-all)](https://central.sonatype.com/namespace/io.github.makan1869)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

[detekt 2](https://detekt.dev) rule sets that find [OWASP Top 10 (2025)](https://owasp.org/Top10/2025/)
issues in Kotlin code, with dedicated rule sets for **Spring** and **Quarkus**.

```kotlin
// build.gradle.kts
plugins {
  id("dev.detekt") version "2.0.0-alpha.8"
}

dependencies {
  detektPlugins("io.github.makan1869:security-scanner-spring:0.0.1")
}
```

```
Demo.kt:28:25 [A05:2025] 'query' receives a SQL string built from dynamic values; this allows SQL
injection. Use bind parameters (? / :name) and pass the values separately. [SqlInjection]
```

## Modules

| Module | For | Docs |
| --- | --- | --- |
| `security-scanner-core` | Any Kotlin / JVM code: crypto, TLS, JDBC/JPA, XML, deserialization, JWT, logging, Gradle build scripts | [usage](docs/security-scanner-core/README.md) &middot; [rules](docs/security-scanner-core/rules.md) |
| `security-scanner-spring` | Spring Framework, Boot, Security, Data (JPA, REST, MongoDB, Elasticsearch, Redis) and Shell (includes core) | [usage](docs/security-scanner-spring/README.md) &middot; [rules](docs/security-scanner-spring/rules.md) |
| `security-scanner-quarkus` | Quarkus REST, Quarkus Security, Panache, Qute (includes core) | [usage](docs/security-scanner-quarkus/README.md) &middot; [rules](docs/security-scanner-quarkus/rules.md) |
| `security-scanner-all` | Everything above | [usage](docs/security-scanner-all/README.md) |

All artifacts are published to Maven Central under `io.github.makan1869` and require detekt
`2.0.0-alpha.8`.

## Documentation

- [Overview](docs/README.md): choosing a module, how the rules work, suppressing findings,
  limitations
- Usage per module: [core](docs/security-scanner-core/README.md),
  [spring](docs/security-scanner-spring/README.md),
  [quarkus](docs/security-scanner-quarkus/README.md), [all](docs/security-scanner-all/README.md)
- Rules per module: [core](docs/security-scanner-core/rules.md),
  [spring](docs/security-scanner-spring/rules.md),
  [quarkus](docs/security-scanner-quarkus/rules.md)
- [Contributing](CONTRIBUTING.md): building, adding a rule, project structure
- [Releasing](RELEASING.md): publishing to Maven Central

## Acknowledgements

Inspired by [kotlin-security-scanner](https://github.com/JasminGuberinic/kotlin-security-scanner);
written from scratch for detekt 2.

## License

[Apache License 2.0](LICENSE)
