# Contributing

Thanks for helping improve security-scanner! Bug reports, false-positive reports, new rules and
documentation fixes are all welcome.

## Reporting issues

Open an [issue](https://github.com/makan1869/security-scanner/issues) with:

- the rule name and module (e.g. `security-scanner-spring:SqlInjection`),
- a minimal Kotlin snippet that is reported but shouldn't be (false positive), or isn't reported
  but should be (false negative),
- the security-scanner and detekt versions.

Please report vulnerabilities in security-scanner itself privately through
[GitHub security advisories](https://github.com/makan1869/security-scanner/security/advisories/new),
not in a public issue.

## Development setup

You need a JDK 17 or newer; Gradle comes with the wrapper.

```shell
git clone https://github.com/makan1869/security-scanner.git
cd security-scanner
./gradlew check
```

| Command | What it does |
| --- | --- |
| `./gradlew ktfmtFormat` | Formats all Kotlin code with [ktfmt](https://github.com/facebook/ktfmt) |
| `./gradlew check` | ktfmt check, detekt on the project's own code, tests, and the rule docs check, for every module |
| `./gradlew generateRuleDocs` | Regenerates `docs/<module>/rules.md` from the rule sources |
| `./gradlew :security-scanner-spring:test` | Runs one module's tests |
| `./gradlew publishToMavenLocal` | Publishes all modules to `~/.m2` to try them in another project |

To try a local build in another project, publish to Maven Local and use the `-SNAPSHOT` version:

```kotlin
repositories { mavenLocal() }
dependencies { detektPlugins("io.github.makan1869:security-scanner-spring:0.0.2-SNAPSHOT") }
```

## Project structure

```
security-scanner-core/      rule set security-scanner-core, shared base classes and PSI helpers
security-scanner-spring/    rule set security-scanner-spring (depends on core)
security-scanner-quarkus/   rule set security-scanner-quarkus (depends on core)
security-scanner-all/       no code; depends on all rule modules
architecture-rules/         unpublished detekt rules that guard this build's module structure
build-logic/                Gradle convention plugins
config/detekt/detekt.yml    detekt configuration for the project's own code
docs/                       user documentation, one folder per module
```

**Module dependencies.** Every rule module depends on `security-scanner-core` and on nothing else;
core depends on no module; only `security-scanner-all` depends on everything. This matters for
users: detekt loads every rule set it finds on the plugin classpath, so a dependency between two
rule modules would load one framework's rules for users of the other. The `ModuleDependency` rule
in `architecture-rules` enforces this on both the build scripts and the imports, and fails
`./gradlew check` on a violation.

**Shared code** lives in core: `SecurityRule` (the base class of every rule), `OwaspCategory`, and
PSI helpers in `nl.makan1869.securityscanner.psi`. The helpers are public so the other modules can
use them, but they are marked `@InternalSecurityScannerApi` and are not a stable API. Helpers used
by a single module stay `internal` in that module (e.g. `SpringRequestHandlers.kt`,
`QuarkusResources.kt`).

**Packages:** rules live in `nl.makan1869.securityscanner.<module>.<category>`, where the category
is one of `accesscontrol` (A01), `misconfiguration` (A02), `supplychain` (A03), `cryptography`
(A04), `injection` (A05), `design` (A06), `authentication` (A07), `integrity` (A08), `logging`
(A09) and `exceptions` (A10).

## Adding a rule

1. **Pick the module.** If the rule only needs JDK or general library APIs, it belongs in core. If
   it needs framework knowledge (annotations, framework classes), it belongs in that framework's
   module. Core must not report framework APIs; when a method name exists in a framework and in a
   plain library and can't be told apart without types, the check goes to core.
2. **Write the rule** in `src/main/kotlin/nl/makan1869/securityscanner/<module>/<category>/`:

   ```kotlin
   /**
    * One paragraph on what is reported and why it is a risk, and what to do instead.
    *
    * Noncompliant:
    * ```kotlin
    * MessageDigest.getInstance("MD5")
    * ```
    *
    * Compliant:
    * ```kotlin
    * MessageDigest.getInstance("SHA-256")
    * ```
    */
   class WeakHashAlgorithm(config: Config) :
       SecurityRule(config, OwaspCategory.A04, "Weak hash algorithms must not be used.") {

     override fun visitCallExpression(expression: KtCallExpression) {
       super.visitCallExpression(expression)
       if (/* matches */) {
         report(expression, "MD5 is a broken hash; use SHA-256 or stronger.")
       }
     }
   }
   ```

   - The class name is the rule name. A rule that covers the same kind of issue as a rule in
     another module uses the same name (e.g. `SqlInjection`), and the two must check disjoint APIs
     so that no code is reported twice.
   - Messages say what is wrong and how to fix it. Never include secret values in messages.
   - Rules are PSI-only (no type resolution): match on simple names, support the idioms people
     actually write (chained, lambda and DSL styles), and prefer precision over recall.
   - Options use `@Configuration("...") private val x: T by config(default)`.
   - Avoid `/**` or `/*` inside KDoc examples; Kotlin nests comments, which breaks parsing.
3. **Register it** in the module's `SecurityScanner<Module>Provider` (in its OWASP category
   section) and add it to the module's `src/main/resources/config/config.yml` with `active: true`
   and its options. `SecurityScanner<Module>ProviderTest` fails if the two disagree.
4. **Test it** in `src/test/kotlin/.../<category>/<Rule>Test.kt` with `rule.lint(code, compile =
   false)` (frameworks aren't on the test classpath). Cover every reported pattern and add negative
   tests for code that must not be reported, including the code that the same-named rule in another
   module reports.
5. **Regenerate the docs** with `./gradlew generateRuleDocs`; the rule's KDoc, examples and options
   become its section in `docs/<module>/rules.md`. Update the module's `docs/<module>/README.md` if
   the rule needs usage notes.
6. Run `./gradlew ktfmtFormat check`.

## Code style and quality gates

- **Formatting** is owned by ktfmt; run `./gradlew ktfmtFormat` before committing. CI runs
  `ktfmtCheck`.
- **detekt** runs on the project's own code with every built-in rule set active (`allRules = true`,
  plus the `ruleauthors` and `libraries` rule sets). Fix findings in the code; deviations from the
  defaults are listed in `config/detekt/detekt.yml`, each with a reason, and need one too.
- **Docs** in `docs/<module>/rules.md` are generated; `./gradlew check` fails when they are out of
  date. Edit the rule's KDoc instead.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Keep each pull request focused on one change, with tests.
3. Make sure `./gradlew check` passes; CI runs the same command.
4. Describe what the change detects (or stops detecting) and why, ideally with the snippet from
   the issue.

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE).
