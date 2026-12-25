# TODO

Open follow-up tasks for security-scanner. Do the tasks in this sequence where a task needs an
earlier one.

## Now

- [x] **Rewrite the rule KDoc in the project writing style.** The KDoc, finding messages and
      option descriptions of all rules use the style from AGENTS.md.
- [x] **Protect `main`.** The ruleset "Protect main" does these things:
  - Block force pushes.
  - Block deletion.
  - Make the `check` status necessary.
  - Make signed commits necessary.
  - Let the maintainer bypass the ruleset.

## Release secrets

- [x] **Put the release secrets in the `release` environment.** `SIGNING_KEY` and
      `SIGNING_KEY_ID` are already there. Add the other three values:

  ```shell
  gh secret set MAVEN_CENTRAL_USERNAME --env release -R makan1869/security-scanner
  gh secret set MAVEN_CENTRAL_PASSWORD --env release -R makan1869/security-scanner
  gh secret set SIGNING_KEY_PASSWORD --env release -R makan1869/security-scanner
  ```

- [x] **Make sure that the environment has all four secrets.**

  ```shell
  gh secret list --env release -R makan1869/security-scanner
  ```

- [x] **Delete the repository secrets.** Do this only after the previous two tasks.

  ```shell
  gh secret delete MAVEN_CENTRAL_USERNAME -R makan1869/security-scanner
  gh secret delete MAVEN_CENTRAL_PASSWORD -R makan1869/security-scanner
  gh secret delete SIGNING_KEY_PASSWORD -R makan1869/security-scanner
  ```

## Account

- [x] **Add the public GPG key to GitHub.** Then GitHub shows the signed commits as verified.

  ```shell
  gh auth refresh -h github.com -s write:gpg_key
  gpg --armor --export C832F5FAF7990110 | gh gpg-key add -
  ```

- [x] **Make sure that two-factor authentication is on** for the GitHub account.
- [x] **Make sure that Copilot Autofix is off** in *Settings* → *Advanced Security*.

## Dependencies

- [x] **Dependabot pull request #1.** Merged as `ec22e47` (Gradle 9.9.4, JUnit 6.1.3, AssertJ
      3.27.7), with the new checksums.
- [x] **Dependabot pull request #2.** Closed. Pull request #1 contained the same change.
- [ ] **Dependabot does not answer commands.** It did not react to `@dependabot rebase` or
      `@dependabot squash and merge` on pull request #1. No Dependabot update job ran after the
      Actions settings changed (only selected actions, SHA pinning required). Examine the job log
      in *Insights* → *Dependency graph* → *Dependabot*. Change only the setting that stops it.
- [ ] **Dependabot alerts.** There are 15 open alerts. All are in build tools that run only on the
      code of this project. The published artifacts depend only on `kotlin-stdlib`.

  | Package | Alerts | Used by | Fixed version |
  | --- | --- | --- | --- |
  | `org.assertj:assertj-core` 3.27.6 | 1 high | tests | 3.27.7 (pull request #1) |
  | `org.bouncycastle:bcprov-jdk18on` 1.84 | 1 critical, 2 high | Kotlin Gradle plugin (`kotlinBouncyCastleConfiguration`) | 1.85 |
  | `com.google.guava:guava` 33.3.1, 33.5.0 | 1 high | detekt and ktfmt | 33.7.2 |
  | `io.opentelemetry:opentelemetry-api` 1.41.0 | 2 medium | detekt | 1.67.0 |
  | `org.lz4:lz4-java` 1.7.1 | 4 high, 3 medium, 1 low | detekt (Kotlin compiler) | most have no fix in `org.lz4` |

  - For BouncyCastle, Guava and OpenTelemetry: force the fixed versions only in the tool
    configurations (`detekt`, `ktfmt`, `kotlinBouncyCastleConfiguration`). Use a resolution rule in
    the build conventions. Run the full build to make sure that detekt and ktfmt still work.
    Update the checksums.
  - For LZ4: wait for a detekt or Kotlin release with a fixed LZ4. Alternatively, dismiss the
    alerts with the reason "tolerable risk" (only trusted input). A replacement with the
    maintained fork changes a native library in the Kotlin compiler, so do not do it without
    tests.

## Documentation

- [x] **One page for each rule.** Merged as `25189a6`. Each rule name has one page in
      `docs/rules/`, with a section for each module.
- [ ] **Update pull request #3.** Rebase it on `main`, then run `./gradlew generateRuleDocs`. Its
      documentation change is then one page, `docs/rules/HardcodedSecret.md`.

## Code scanning

- [ ] **Enable CodeQL for Kotlin.** CodeQL supports only Kotlin versions below 2.4.30. The project
      uses Kotlin 2.5.0. When CodeQL supports Kotlin 2.5, add `java-kotlin` to the default setup.
      Make sure that the first Kotlin analysis passes. A failed analysis shows a configuration
      error on the Security page until you delete it.

## Release

- [x] **Release 0.0.2.** Version 0.0.2 is on Maven Central. Use [RELEASING.md](RELEASING.md) for
      the next release.
- [ ] **detekt marketplace pull request.**
      [detekt/detekt#10047](https://github.com/detekt/detekt/pull/10047) has an approval and all
      checks pass. An empty commit (`63bccfa`) ran the CI again after the Adoptium API came back.
      The approval stayed. Wait for a maintainer to merge it.
