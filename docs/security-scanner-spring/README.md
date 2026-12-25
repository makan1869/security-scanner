# security-scanner-spring

OWASP Top 10 checks for **Spring Framework, Spring Boot, Spring Security, Spring Data and Spring
Shell** applications. They are in addition to the checks in
[security-scanner-core](../security-scanner-core/README.md), which this module includes as a
dependency.

The rules know:

- **Spring Security configuration** in all three styles: the classic chain
  (`http.csrf().disable()`), the lambda style (`http.csrf { it.disable() }`, and method references
  such as `AbstractHttpConfigurer::disable`) and the Kotlin DSL (`http { csrf { disable() } }`).
  They know servlet and WebFlux (`ServerHttpSecurity`, `anyExchange()`).
- **Spring MVC / WebFlux request handlers:** functions with the annotations `@GetMapping`, `@PostMapping`,
  `@RequestMapping` and others, and the parameters that carry user input (`@RequestParam`, `@PathVariable`,
  `@RequestBody`, `@RequestHeader`, `@CookieValue`, `@ModelAttribute`, multipart file names).
- **Spring for GraphQL and Spring messaging:** `@Argument` parameters of `@QueryMapping` and
  `@MutationMapping` functions, and `@Payload` parameters of `@MessageMapping` functions, are also
  user input.
- **Spring Shell commands:** parameters of `@ShellMethod` and `@Command` functions are also user input.
  They come from the person who types the command, possibly over SSH. Commands that change state
  need an availability check.
- **Data access:** `JdbcTemplate`, `NamedParameterJdbcTemplate`, `JdbcClient`, R2DBC
  `DatabaseClient`, Spring LDAP (`LdapTemplate`, `LdapQueryBuilder`).
- **Spring Data:** JPA (`JpaSort.unsafe`, entities that code binds directly from requests), Spring Data REST
  (`@RepositoryRestResource`), MongoDB (`BasicQuery`, `Document.parse`, `$where`, `regex`),
  Elasticsearch (`StringQuery`, `wrapperQuery`) and Redis (`RedisScript`, `eval`).
- **HTTP clients:** `RestTemplate`, `WebClient` and `RestClient` calls to URLs from user input
  (server-side request forgery).
- **Headers, sessions and OAuth2:** weak Content-Security-Policy and HSTS values, logout and
  session settings, remember-me cookies, OAuth2 grant types and redirect URIs.
- SpEL, view names (Thymeleaf), regular expressions from user input, Spring Security Crypto
  (`PasswordEncoder`s and their parameters, `Encryptors`), Spring Session cookies, Actuator,
  `@Value` defaults, `@ExceptionHandler` and `@ControllerAdvice`, and the Redis and remoting
  serializers of Spring.

**Rules:** [rules](../rules/README.md#security-scanner-spring) &middot; rule set id: `security-scanner-spring` (plus
`security-scanner-core`)

## Installation

```kotlin
// build.gradle.kts
plugins {
  id("dev.detekt") version "2.0.0-alpha.8"
}

dependencies {
  detektPlugins("io.github.makan1869:security-scanner-spring:0.0.2")
}
```

## Configuration

Every rule is active by default. In your `detekt.yml`, change only what you need. Configure the
core rules under their own rule set id:

```yaml
security-scanner-spring:
  # Bean validation is applied elsewhere (for example a custom argument resolver).
  MissingRequestBodyValidation:
    active: false
  WeakPasswordEncoder:
    minimumBcryptStrength: 12
  SqlInjection:
    # `query` and `update` are checked only on receivers whose name or declared type matches this.
    templateReceiverPattern: '(?i).*(jdbc|template|operations|dao).*'
security-scanner-core:
  HardcodedSecret:
    excludes: ['**/test/**', '**/testFixtures/**']
```

All options and their defaults are listed per rule in [rules](../rules/README.md#security-scanner-spring).

## Notes

- **CSRF in stateless APIs.** `CsrfProtectionDisabled` reports each disabled CSRF protection. For
  an API that authenticates only with bearer tokens (no cookies or sessions), this is correct.
  Suppress the finding on the filter chain bean, and add a comment.
- **Actuator.** `ActuatorEndpointsPubliclyExposed` reports `permitAll()` on
  `EndpointRequest.toAnyEndpoint()` or `/actuator/**`. It is correct to expose only health and
  info (`EndpointRequest.to(HealthEndpoint::class.java)`). detekt cannot see exposure that you set
  in `application.yml`.
- **SPA cookies.** `CookieCsrfTokenRepository.withHttpOnlyFalse()` is the documented setup for
  JavaScript clients. `InsecureCookie` does not report it.
- **Handlers only.** Rules that track user input examine only request handlers. They follow values
  through local `val`s and not through other functions. `PathTraversal` and `LogInjection` also
  examine Spring Shell commands. `OpenRedirect` and `ReflectedXss` concern only HTTP responses.
- **Mass assignment.** `MassAssignment` recognises entities with the annotations `@Entity`, `@Document`,
  `@Table`, `@Node` or `@RedisHash` in the same file. It also recognises types whose name matches
  `entityTypePattern` (default `.*Entity`), because detekt analyses one file at a time. Change the
  pattern to match your names, for example `'.*(Entity|Model)'`.
- **Spring Data REST.** `UnprotectedRepositoryRestResource` examines only repositories with the
  `@RepositoryRestResource` annotation. It cannot see repositories that Spring Data REST exports
  without the annotation. A repository is protected when it has `exported = false`, or when the
  interface or a method has a method-security annotation.
- **Shell commands.** `ShellCommandWithoutAvailability` uses the command name to decide if a command
  changes state (`commandNames`, for example `delete...`, `add-user`, `drop table`). If an admin
  shell runs only locally, turn the rule off.
