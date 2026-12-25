# security-scanner documentation

security-scanner is a set of [detekt 2](https://detekt.dev) rule sets. The rules report issues from
the [OWASP Top 10 (2025)](https://owasp.org/Top10/2025/) in Kotlin code.

## Modules

| Module | Use for | Usage | Rules |
| --- | --- | --- | --- |
| `security-scanner-core` | Any Kotlin or JVM project, without checks for a framework | [usage](security-scanner-core/README.md) | [rules](rules/README.md#security-scanner-core) |
| `security-scanner-spring` | Spring Framework, Spring Boot, Spring Security, Spring Data, Spring for GraphQL, Spring messaging and Spring Shell applications | [usage](security-scanner-spring/README.md) | [rules](rules/README.md#security-scanner-spring) |
| `security-scanner-quarkus` | Quarkus applications | [usage](security-scanner-quarkus/README.md) | [rules](rules/README.md#security-scanner-quarkus) |
| `security-scanner-all` | Projects that use more than one framework, or all rules | [usage](security-scanner-all/README.md) | all of the rules above |

`security-scanner-spring` and `security-scanner-quarkus` depend on `security-scanner-core`. Each
of them includes the core rule set. Add one module only. Do not add core with it.

## Compatibility

| security-scanner | detekt | Kotlin |
| --- | --- | --- |
| 0.0.x | 2.0.0-alpha.8 | 2.5 |

detekt 2 is in alpha, and its rule API can change between alpha versions. Each release is for one
detekt version.

## How the rules work

- **One rule set for each module.** Each module registers its own rule set. The name of the rule
  set is the name of the module (`security-scanner-core`, `security-scanner-spring`,
  `security-scanner-quarkus`). Each module has its defaults in its own `config/config.yml`. detekt
  merges them. In your `detekt.yml`, list only the rules that you want to change.
- **All rules are active by default.** To turn a rule off, set `active: false`. To limit a rule,
  use the `excludes` and `includes` path patterns of detekt.
- **Each finding shows the OWASP category.** A message starts with the category code, for example
  `[A05:2025] 'query' receives a SQL string built from dynamic values; ...`. Each rule links to
  the page of its OWASP category.
- **Same name, different APIs.** A framework module and core can check the same kind of issue. Then
  the rules have the same name (for example `SqlInjection` in core, spring and quarkus) and cover
  different APIs. Core covers JDBC and JPA, spring covers `JdbcTemplate`, and quarkus covers
  Panache. Two rules never report the same code.
- **PSI only.** The rules work on Kotlin syntax trees and do not use type resolution. Because of
  this, detekt does not need your compile classpath. The rules match on simple names
  (`JdbcTemplate`, `@GetMapping`). They follow data only in one function (parameters and local
  `val`s).

## Suppressing findings

If a finding is a false positive or an accepted risk, suppress it. Add a comment that gives the
reason:

```kotlin
// Stateless API authenticated with bearer tokens only; no cookies, so no CSRF exposure.
@Suppress("CsrfProtectionDisabled")
@Bean
fun apiFilterChain(http: HttpSecurity): SecurityFilterChain = http.csrf { it.disable() }.build()
```

`@Suppress("RuleName")` matches the rule in every rule set. To select one rule set, use
`@Suppress("security-scanner-spring:RuleName")`.

## Limitations

- **No type resolution.** A rule can report an unrelated API that has a method with the same name
  as a sink (false positive). Some rules reduce this with receiver heuristics that you can
  configure. Examples are `templateReceiverPattern` for `SqlInjection` in Spring and `clientNames`
  for `SqlInjection` in Quarkus.
- **Local data flow only.** The rules do not follow tainted values that go through other
  functions, fields or `var` reassignments (false negatives).
- **No analysis of configuration files.** detekt cannot see the settings in
  `application.properties` and `application.yml` (for example
  `quarkus.security.jaxrs.deny-unannotated-endpoints` or `management.endpoints.web.exposure`).

## Contributing

See [CONTRIBUTING.md](../CONTRIBUTING.md).
