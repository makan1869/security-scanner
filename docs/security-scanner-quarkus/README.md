# security-scanner-quarkus

OWASP Top 10 checks for **Quarkus** applications. They are in addition to the checks in
[security-scanner-core](../security-scanner-core/README.md), which this module includes as a
dependency.

The rules know:

- **Quarkus REST / JAX-RS resources:** functions with the annotations `@GET`, `@POST`, `@PUT`, `@PATCH`,
  `@DELETE` and others, and Reactive Routes (`@Route`). User input comes from `@PathParam`, `@QueryParam`,
  `@FormParam`, `@HeaderParam`, `@CookieParam`, `@BeanParam`, the Quarkus REST variants
  (`@RestPath`, `@RestQuery`, `@RestForm` and others), `@Param` / `@Body`, the request body parameter and
  `FileUpload.fileName()`.
- **SmallRye GraphQL and WebSockets:** parameters of `@Query` and `@Mutation` functions, and of
  `@OnTextMessage`, `@OnBinaryMessage` and `@OnMessage` functions, are also user input.
- **Quarkus Security:** `@RolesAllowed`, `@Authenticated`, `@PermissionsAllowed`, `@PermitAll`,
  `@DenyAll`, quarkus-security-jpa `@Password`, `BcryptUtil` and `@TestSecurity`.
- **Data access:** Hibernate ORM / Reactive with Panache (`Person.find(...)`, repositories) and
  the Vert.x reactive SQL client (`pool.query(...)`, `preparedQuery(...)`).
- **HTTP clients:** the Quarkus REST client, the Vert.x `WebClient` and JAX-RS client targets
  that use URLs from user input (server-side request forgery).
- Regular expressions from user input.
- **Qute** templates (`Qute.fmt`, `Engine.parse`, `RawString`), MicroProfile Config
  (`@ConfigProperty`, `@ConfigMapping` / `@WithDefault`), `ExceptionMapper` and
  `@ServerExceptionMapper`, Quarkus `Log` and JBoss Logging.

**Rules:** [rules](../rules/README.md#security-scanner-quarkus) &middot; rule set id: `security-scanner-quarkus` (plus
`security-scanner-core`)

## Installation

```kotlin
// build.gradle.kts
plugins {
  id("dev.detekt") version "2.0.0-alpha.8"
}

dependencies {
  detektPlugins("io.github.makan1869:security-scanner-quarkus:0.0.2")
}
```

## Configuration

Every rule is active by default. In your `detekt.yml`, change only what you need. Configure the
core rules under their own rule set id:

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

All options and their defaults are listed per rule in [rules](../rules/README.md#security-scanner-quarkus).

## Notes

- **Unannotated endpoints.** `UnsecuredMutatingEndpoint` reports `@POST`, `@PUT`, `@PATCH` and
  `@DELETE` resource methods that have no security annotation on the method or the class. Your
  application can deny unannotated endpoints with
  `quarkus.security.jaxrs.deny-unannotated-endpoints=true` (or can set
  `quarkus.security.jaxrs.default-roles-allowed`). In this case, turn the rule off, because
  detekt cannot read `application.properties`. An explicit `@PermitAll` is a decision, and the
  rule does not report it.
- **`@TestSecurity`.** `TestSecurityInProductionCode` uses its default `excludes` (test sources,
  integration-test sources, and `*Test.kt` and `*IT.kt` files) to examine only production code. If
  you override `excludes`, keep these defaults.
- **Panache.** `SqlInjection` checks Panache methods (`find`, `list`, `stream`, `delete`, `update`,
  `count`) only on receivers that look like Panache. These are a capitalised entity
  (`Person.find(...)`), a name that ends in `Repository` or `Repo`, and calls in a class with a
  `Panache*` supertype.
- **Request bodies.** The request body parameter is the first parameter of the resource method that
  has no binding annotation and no `@Context`, and whose type the framework does not inject
  (`UriInfo`, `SecurityContext`, `RoutingContext` and others).
