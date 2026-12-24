# security-scanner documentation

security-scanner is a set of [detekt 2](https://detekt.dev) rule sets that report issues from the
[OWASP Top 10 (2025)](https://owasp.org/Top10/2025/) in Kotlin code.

## Modules

| Module | Use it for | Usage | Rules |
| --- | --- | --- | --- |
| `security-scanner-core` | Any Kotlin / JVM project, without framework-specific checks | [usage](security-scanner-core/README.md) | [rules](security-scanner-core/rules.md) |
| `security-scanner-spring` | Spring Framework, Spring Boot, Spring Security, Spring Data and Spring Shell applications | [usage](security-scanner-spring/README.md) | [rules](security-scanner-spring/rules.md) |
| `security-scanner-quarkus` | Quarkus applications | [usage](security-scanner-quarkus/README.md) | [rules](security-scanner-quarkus/rules.md) |
| `security-scanner-all` | Projects that mix frameworks, or to get every rule | [usage](security-scanner-all/README.md) | all of the above |

`security-scanner-spring` and `security-scanner-quarkus` depend on `security-scanner-core`, so
either one also brings in the core rule set. Add a single module; there is no need to add core
next to it.

## Compatibility

| security-scanner | detekt | Kotlin |
| --- | --- | --- |
| 0.0.x | 2.0.0-alpha.8 | 2.5 |

detekt 2 is still in alpha and its rule API can change between alphas, so each release targets one
specific detekt version.

## How the rules work

- **One rule set per module.** Each module registers its own rule set, named after the module
  (`security-scanner-core`, `security-scanner-spring`, `security-scanner-quarkus`), and ships
  its defaults in its own `config/config.yml`. detekt merges them; you only list the rules you want
  to change in your `detekt.yml`.
- **All rules are active by default.** Turn a rule off with `active: false`, or limit it with
  detekt's `excludes` / `includes` path patterns.
- **OWASP category in every finding.** Messages start with the category code, e.g.
  `[A05:2025] 'query' receives a SQL string built from dynamic values; ...`, and every rule links to
  its OWASP category page.
- **Same name, different APIs.** When a framework module and core check the same kind of issue, the
  rules share a name (for example `SqlInjection` in core, spring and quarkus) and cover disjoint
  APIs: core covers JDBC/JPA, spring covers `JdbcTemplate`, quarkus covers Panache. Code is never
  reported by two of them.
- **PSI only.** The rules work on Kotlin syntax trees without type resolution, so detekt does not
  need your compile classpath. They match on simple names (`JdbcTemplate`, `@GetMapping`) and follow
  data only within one function (parameters and local `val`s).

## Suppressing findings

Suppress a finding where it is a false positive or an accepted risk, with a comment saying why:

```kotlin
// Stateless API authenticated with bearer tokens only; no cookies, so no CSRF exposure.
@Suppress("CsrfProtectionDisabled")
@Bean
fun apiFilterChain(http: HttpSecurity): SecurityFilterChain = http.csrf { it.disable() }.build()
```

`@Suppress("RuleName")` matches the rule in every rule set; use
`@Suppress("security-scanner-spring:RuleName")` to target one rule set.

## Limitations

- **No type resolution.** An unrelated API whose methods share a name with a sink can be reported
  (false positive). Several rules narrow this down with receiver heuristics that you can configure,
  e.g. `templateReceiverPattern` for Spring's `SqlInjection` or `clientNames` for Quarkus'.
- **Local data flow only.** Tainted values that pass through other functions, fields or `var`
  reassignments are not followed (false negatives).
- **Configuration files are not analysed.** Settings in `application.properties` / `application.yml`
  (e.g. `quarkus.security.jaxrs.deny-unannotated-endpoints` or `management.endpoints.web.exposure`)
  are invisible to detekt.

## Contributing

See [CONTRIBUTING.md](../CONTRIBUTING.md).
