# security-scanner-spring

OWASP Top 10 checks for **Spring Framework, Spring Boot, Spring Security, Spring Data and Spring
Shell** applications, on top of everything in
[security-scanner-core](../security-scanner-core/README.md) (included as a dependency).

The rules understand:

- **Spring Security configuration** in all three styles: the classic chain
  (`http.csrf().disable()`), the lambda style (`http.csrf { it.disable() }`, method references such
  as `AbstractHttpConfigurer::disable`) and the Kotlin DSL (`http { csrf { disable() } }`); servlet
  and WebFlux (`ServerHttpSecurity`, `anyExchange()`).
- **Spring MVC / WebFlux request handlers:** functions annotated `@GetMapping`, `@PostMapping`,
  `@RequestMapping`, ... and the parameters that carry user input (`@RequestParam`, `@PathVariable`,
  `@RequestBody`, `@RequestHeader`, `@CookieValue`, `@ModelAttribute`, multipart file names).
- **Spring Shell commands:** parameters of `@ShellMethod` / `@Command` functions are user input too
  (they come from whoever types the command, possibly over SSH), and state-changing commands need an
  availability check.
- **Data access:** `JdbcTemplate`, `NamedParameterJdbcTemplate`, `JdbcClient`, R2DBC
  `DatabaseClient`, Spring LDAP (`LdapTemplate`, `LdapQueryBuilder`).
- **Spring Data:** JPA (`JpaSort.unsafe`, entities bound straight from requests), Spring Data REST
  (`@RepositoryRestResource`), MongoDB (`BasicQuery`, `Document.parse`, `$where`, `regex`),
  Elasticsearch (`StringQuery`, `wrapperQuery`) and Redis (`RedisScript`, `eval`).
- SpEL, Spring Security Crypto (`PasswordEncoder`s, `Encryptors`), Spring Session cookies,
  Actuator, `@Value` defaults, `@ExceptionHandler` / `@ControllerAdvice`, Spring's Redis and remoting
  serializers.

**Rules:** [rules.md](rules.md) &middot; rule set id: `security-scanner-spring` (plus
`security-scanner-core`)

## Installation

```kotlin
// build.gradle.kts
plugins {
  id("dev.detekt") version "2.0.0-alpha.8"
}

dependencies {
  detektPlugins("io.github.makan1869:security-scanner-spring:0.0.1")
}
```

## Configuration

Every rule is active by default. Change only what you need in your `detekt.yml`; core rules are
configured under their own rule set id:

```yaml
security-scanner-spring:
  # Bean validation is applied elsewhere (e.g. a custom argument resolver).
  MissingRequestBodyValidation:
    active: false
  WeakPasswordEncoder:
    minimumBcryptStrength: 12
  SqlInjection:
    # `query` / `update` are only checked on receivers whose name or declared type matches this.
    templateReceiverPattern: '(?i).*(jdbc|template|operations|dao).*'
security-scanner-core:
  HardcodedSecret:
    excludes: ['**/test/**', '**/testFixtures/**']
```

All options and their defaults are listed per rule in [rules.md](rules.md).

## Notes

- **CSRF in stateless APIs.** `CsrfProtectionDisabled` reports every disabled CSRF protection. For
  an API that authenticates only with bearer tokens (no cookies or sessions) that is fine: suppress
  the finding on the filter chain bean with a comment.
- **Actuator.** `ActuatorEndpointsPubliclyExposed` reports `permitAll()` on
  `EndpointRequest.toAnyEndpoint()` or `/actuator/**`; exposing only health/info
  (`EndpointRequest.to(HealthEndpoint::class.java)`) is fine. Exposure configured in
  `application.yml` is not visible to detekt.
- **SPA cookies.** `CookieCsrfTokenRepository.withHttpOnlyFalse()` is the documented setup for
  JavaScript clients and is not reported by `InsecureCookie`.
- **Handlers only.** Rules that track user input only look inside request handlers and follow values
  through local `val`s, not through other functions. `PathTraversal` and `LogInjection` also look
  inside Spring Shell commands; `OpenRedirect` and `ReflectedXss` only concern HTTP responses.
- **Mass assignment.** `MassAssignment` recognises entities annotated `@Entity`, `@Document`,
  `@Table`, `@Node` or `@RedisHash` in the same file, and types whose name matches
  `entityTypePattern` (default `.*Entity`), since detekt analyses one file at a time. Adjust the
  pattern to your naming, e.g. `'.*(Entity|Model)'`.
- **Spring Data REST.** `UnprotectedRepositoryRestResource` only looks at repositories annotated
  `@RepositoryRestResource`; repositories that Spring Data REST exports without the annotation are
  not visible. `exported = false` or a method-security annotation on the interface or a method
  counts as protected.
- **Shell commands.** `ShellCommandWithoutAvailability` decides "state-changing" from the command
  name (`commandNames`, e.g. `delete...`, `add-user`, `drop table`). For an admin shell that only
  runs locally, turn it off.
