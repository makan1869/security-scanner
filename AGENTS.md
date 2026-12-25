# Instructions for agents

This file gives the rules and the open tasks for work on security-scanner. Read it before you
change the repository. Also read [CONTRIBUTING.md](CONTRIBUTING.md) and
[RELEASING.md](RELEASING.md).

## Rules for all work

### Language

- Write all text in ASD-STE100 (Simplified Technical English). This applies to documents, KDoc,
  code comments, finding messages, commit messages, pull request descriptions and review comments.
- Use short sentences: max 20 words for instructions and max 25 words for descriptions.
- Write instructions in the imperative. Use the active voice. Give one instruction in each
  sentence.
- Do not use "e.g.", "i.e." or "etc.". Do not use contractions.
- Code, identifiers, API names, commands and paths stay as they are.
- Do not name the writing standard in code comments, commit messages or pull request
  descriptions. Only write in its style.

### No traces of tools

- Do not mention assistants, language models or the tools that helped to write a change. This
  applies to commits, trailers (for example `Co-Authored-By`), files, documents, tags, release
  notes and pull requests.
- The author of all commits is the maintainer, Makan Sepehrifar.

### Commits

- Make one focused commit for each area or logical change.
- Push each commit when the build passes. Do not collect many changes in one large commit.
- Sign all commits and tags. The repository Git configuration signs with the primary key
  `C832F5FAF7990110`. GnuPG shows a passphrase dialog. Wait for the maintainer to type the
  passphrase.
- Before each commit, run:

  ```shell
  ./gradlew ktfmtFormat generateRuleDocs check
  ```

- Do not push tags, start releases or change repository settings when the maintainer did not ask
  for it.

### Pull requests

- Do not add a "Validation" section to a pull request description.

### Rules and modules

- `security-scanner-core` has no knowledge of frameworks. `security-scanner-spring` and
  `security-scanner-quarkus` depend only on core. The `ModuleDependency` rule in
  `architecture-rules` stops the build if a module breaks this.
- Rules use only the Kotlin PSI. Do not use type resolution.
- Keep false positives low. If you are not sure, do not report.
- Rules with the same name in different modules (for example `SqlInjection`) must examine
  different APIs. The same code must never get two findings.
- Each rule needs:
  - KDoc with prose, then a `Noncompliant:` line and a fenced `kotlin` block, then a `Compliant:`
    line and a fenced `kotlin` block. The docs generator reads this structure.
  - A literal description string in `SecurityRule(config, OwaspCategory.AXX, "...")`.
  - An entry in the module provider and in the module `config.yml`.
  - Tests for each reported pattern and for code that must not be reported.
- Do not write `/*` or `/**` in KDoc examples. Kotlin nests comments.
- Shared helpers in `nl.makan1869.securityscanner.psi` are public and use
  `@InternalSecurityScannerApi`.

### Documentation

- `docs/<module>/rules.md` is generated. Do not edit it. Change the KDoc, then run
  `./gradlew generateRuleDocs`. `check` fails if the file is old.
- The usage pages (`docs/<module>/README.md`), `README.md`, `CONTRIBUTING.md` and `RELEASING.md`
  are written by hand. Update them when the coverage changes.

### Dependencies

- The build verifies all dependencies against `gradle/verification-metadata.xml`.
- When a dependency or a plugin changes, update the checksums with an empty Gradle user home:

  ```shell
  GRADLE_USER_HOME="$(mktemp -d)" ./gradlew --write-verification-metadata sha256 \
    help check publishToMavenLocal
  ```

- Examine the changes in `gradle/verification-metadata.xml` before you commit them.

### Security configuration on GitHub

- Pin each action to a commit SHA, with the release in a comment. The repository requires SHA
  pinning and allows only actions from GitHub and `gradle/actions`.
- The release secrets are in the `release` environment. Do not add secrets at repository level.
- `v*` tags are immutable. Only administrators can make them.

## Open tasks

The open tasks are in [TODO.md](TODO.md). Mark a task as done when you complete it.
