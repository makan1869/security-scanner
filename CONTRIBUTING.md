# Contributing

Thank you for your help with security-scanner. We accept bug reports, false-positive reports, new
rules and documentation fixes.

## Reporting issues

Open an [issue](https://github.com/makan1869/security-scanner/issues). Include this information:

- The rule name and module (for example `security-scanner-spring:SqlInjection`).
- A short Kotlin snippet that the rule reports but must not report (false positive). Or a snippet
  that the rule does not report but must report (false negative).
- The security-scanner version and the detekt version.

To report a vulnerability in security-scanner itself, use
[GitHub security advisories](https://github.com/makan1869/security-scanner/security/advisories/new).
Do not use a public issue.

## Development setup

You need JDK 17 or later. The Gradle wrapper is in the repository.

```shell
git clone https://github.com/makan1869/security-scanner.git
cd security-scanner
./gradlew check
```

| Command | What it does |
| --- | --- |
| `./gradlew ktfmtFormat` | Formats all Kotlin code with [ktfmt](https://github.com/facebook/ktfmt) |
| `./gradlew check` | Does the ktfmt check, runs detekt on the code of the project, runs the tests, and checks the rule docs, for every module |
| `./gradlew generateRuleDocs` | Makes the pages in `docs/rules/` again from the rule sources |
| `./gradlew :security-scanner-spring:test` | Runs the tests of one module |
| `./gradlew publishToMavenLocal` | Publishes all modules to `~/.m2`, so that you can test them in another project |

To test a local build in another project, publish to Maven Local. Then use the `-SNAPSHOT` version:

```kotlin
repositories { mavenLocal() }
dependencies { detektPlugins("io.github.makan1869:security-scanner-spring:0.0.3-SNAPSHOT") }
```

## Dependency verification

The build verifies the SHA-256 checksum of each dependency against
`gradle/verification-metadata.xml`. The build fails if a checksum is missing or wrong.

When you add or update a dependency or a Gradle plugin, update the checksums. Use an empty
Gradle user home, so that Gradle reads all POM files as on CI:

```shell
GRADLE_USER_HOME="$(mktemp -d)" ./gradlew --write-verification-metadata sha256 \
  help check publishToMavenLocal
```

Examine the changes in `gradle/verification-metadata.xml` before you commit them. Dependabot
pull requests do not update this file. Run the command on the Dependabot branch, and add the
result to the pull request.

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

**Module dependencies.** Every rule module depends on `security-scanner-core` and on no other
module. Core depends on no module. Only `security-scanner-all` depends on all modules. This is
important for users. detekt loads every rule set on the plugin classpath. A dependency between two
rule modules would load the rules of one framework for the users of the other framework. The
`ModuleDependency` rule in `architecture-rules` enforces this in the build scripts and in the
imports. If a module breaks the rule, `./gradlew check` fails.

**Shared code** is in core. It contains `SecurityRule` (the base class of every rule),
`OwaspCategory`, and the PSI helpers in `nl.makan1869.securityscanner.psi`. The helpers are public,
so the other modules can use them. They have the `@InternalSecurityScannerApi` mark and are not a
stable API. A helper that only one module uses stays `internal` in that module (for example
`SpringRequestHandlers.kt` and `QuarkusResources.kt`).

**Packages:** the rules are in `nl.makan1869.securityscanner.<module>.<category>`. The category is
one of `accesscontrol` (A01), `misconfiguration` (A02), `supplychain` (A03), `cryptography`
(A04), `injection` (A05), `design` (A06), `authentication` (A07), `integrity` (A08), `logging`
(A09) and `exceptions` (A10).

## Adding a rule

1. **Pick the module.** If the rule needs only JDK APIs or general library APIs, put it in core.
   If the rule needs knowledge of a framework (annotations, framework classes), put it in the
   module of that framework. Core must not report framework APIs. A method name can exist in a
   framework and in a plain library. If you cannot find the difference without types, put the
   check in core.
2. **Write the rule** in `src/main/kotlin/nl/makan1869/securityscanner/<module>/<category>/`:

   ```kotlin
   /**
    * One paragraph that says what the rule reports, why it is a risk, and what to do instead.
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

   - The class name is the rule name. If a rule in another module covers the same kind of issue,
     use the same name (for example `SqlInjection`). The two rules must check different APIs, so
     that the rules do not report the same code two times.
   - Each message says what is wrong and how to fix it. Do not put secret values in messages.
   - Rules use PSI only (no type resolution). Match on simple names. Support the styles that
     developers write (chained, lambda and DSL styles). Choose precision before recall.
   - Write options as `@Configuration("...") private val x: T by config(default)`.
   - Do not use `/**` or `/*` in KDoc examples. Kotlin nests comments, and this breaks parsing.
3. **Register the rule** in the `SecurityScanner<Module>Provider` of the module, in its OWASP
   category section. Add the rule to `src/main/resources/config/config.yml` of the module with
   `active: true` and its options. If the two files do not agree, `SecurityScanner<Module>ProviderTest`
   fails.
4. **Test the rule** in `src/test/kotlin/.../<category>/<Rule>Test.kt` with `rule.lint(code,
   compile = false)`. The frameworks are not on the test classpath. Test every reported pattern.
   Add negative tests for code that the rule must not report. This includes the code that the
   rule with the same name in another module reports.
5. **Make the docs again** with `./gradlew generateRuleDocs`. The KDoc, the examples and the
   options of the rule become its section on the page `docs/rules/<Rule>.md`. Rules with the same
   name in several modules share one page. If the rule needs usage
   notes, update `docs/<module>/README.md`.
6. Run `./gradlew ktfmtFormat check`.

## Code style and quality gates

- **Formatting:** ktfmt controls the format. Run `./gradlew ktfmtFormat` before you commit. CI runs
  `ktfmtCheck`.
- **detekt:** detekt runs on the code of the project with every built-in rule set active
  (`allRules = true`, and the `ruleauthors` and `libraries` rule sets). Fix the findings in the
  code. `config/detekt/detekt.yml` lists each change from the defaults with a reason. A new change
  also needs a reason.
- **Docs:** `docs/rules/` holds generated files. If they are not current, `./gradlew check`
  fails. Run `./gradlew generateRuleDocs` to fix this. Edit the KDoc of the rule and do not edit the file.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Make each pull request for one change, with tests.
3. Make sure that `./gradlew check` passes. CI runs the same command.
4. Describe what the change starts or stops to detect, and why. If possible, add the snippet from
   the issue.

When you contribute, you agree that the [Apache License 2.0](LICENSE) is the license of your
contributions.
