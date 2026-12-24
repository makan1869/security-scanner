# security-scanner-quarkus

OWASP Top 10 checks for **Quarkus** applications, on top of everything in
[security-scanner-core](../security-scanner-core/README.md) (included as a dependency).

The rules understand:

- **Quarkus REST / JAX-RS resources:** functions annotated `@GET`, `@POST`, `@PUT`, `@PATCH`,
  `@DELETE`, ... and Reactive Routes (`@Route`), with user input from `@PathParam`, `@QueryParam`,
  `@FormParam`, `@HeaderParam`, `@CookieParam`, `@BeanParam`, the Quarkus REST variants
  (`@RestPath`, `@RestQuery`, `@RestForm`, ...), `@Param` / `@Body`, the request body parameter and
  `FileUpload.fileName()`.
- **Quarkus Security:** `@RolesAllowed`, `@Authenticated`, `@PermissionsAllowed`, `@PermitAll`,
  `@DenyAll`, quarkus-security-jpa `@Password`, `BcryptUtil`, and `@TestSecurity`.
- **Data access:** Hibernate ORM / Reactive with Panache (`Person.find(...)`, repositories) and
  the Vert.x reactive SQL client (`pool.query(...)`, `preparedQuery(...)`).
- **Qute** templates (`Qute.fmt`, `Engine.parse`, `RawString`), MicroProfile Config
  (`@ConfigProperty`, `@ConfigMapping` / `@WithDefault`), `ExceptionMapper` and
  `@ServerExceptionMapper`, Quarkus `Log` and JBoss logging.

**Rules:** [rules.md](rules.md) &middot; rule set id: `security-scanner-quarkus` (plus
`security-scanner-core`)

## Installation

```kotlin
// build.gradle.kts
plugins {
  id("dev.detekt") version "2.0.0-alpha.8"
}

dependencies {
  detektPlugins("io.github.makan1869:security-scanner-quarkus:0.1.0")
}
```

## Configuration

Every rule is active by default. Change only what you need in your `detekt.yml`; core rules are
configured under their own rule set id:

```yaml
security-scanner-quarkus:
  # Unannotated endpoints are denied via quarkus.security.jaxrs.deny-unannotated-endpoints=true.
  UnsecuredMutatingEndpoint:
    active: false
  SqlInjection:
    # Receiver names of Vert.x SQL clients.
    clientNames: '(?i).*(pool|client|connection|conn|db)'
  WeakPasswordStorage:
    minimumIterationCount: 12
security-scanner-core:
  HardcodedSecret:
    excludes: ['**/test/**', '**/integrationTest/**']
```

All options and their defaults are listed per rule in [rules.md](rules.md).

## Notes

- **Unannotated endpoints.** `UnsecuredMutatingEndpoint` reports `@POST` / `@PUT` / `@PATCH` /
  `@DELETE` resource methods without a security annotation on the method or class. If your
  application denies unannotated endpoints with
  `quarkus.security.jaxrs.deny-unannotated-endpoints=true` (or sets
  `quarkus.security.jaxrs.default-roles-allowed`), turn the rule off; detekt can't read
  `application.properties`. An explicit `@PermitAll` counts as a decision and is not reported.
- **`@TestSecurity`.** `TestSecurityInProductionCode` relies on its default `excludes` (test,
  integration-test and `*Test.kt` / `*IT.kt` sources) to only look at production code; keep them
  if you override `excludes`.
- **Panache.** `SqlInjection` checks Panache methods (`find`, `list`, `stream`, `delete`, `update`,
  `count`) only on receivers that look like Panache: a capitalised entity (`Person.find(...)`), a
  name ending in `Repository` / `Repo`, or calls inside a class with a `Panache*` supertype.
- **Request bodies.** The request body parameter is the first resource method parameter without a
  binding annotation or `@Context` whose type isn't injected by the framework (`UriInfo`,
  `SecurityContext`, `RoutingContext`, ...).
