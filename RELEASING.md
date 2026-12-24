# Releasing

The [Release workflow](.github/workflows/release.yml) publishes releases to Maven Central when
someone pushes a `v*` tag. All modules have one version and are released together:
`io.github.makan1869:security-scanner-core`, `-spring`, `-quarkus` and `-all`.

## One-time setup

1. **Central Portal account.** Sign in at <https://central.sonatype.com> with the `makan1869`
   GitHub account. For GitHub sign-ins, the system verifies the `io.github.makan1869` namespace
   automatically. Look under *Namespaces* to make sure of this.
2. **User token.** In the Central Portal, open *View Account* → *Generate User Token*. This gives
   a user name and a password. These are not your login credentials.
3. **GPG signing key.** Central needs signed artifacts. CI signs with a signing subkey. The
   primary key stays on your computer.

   ```shell
   gpg --quick-gen-key "Your Name <you@example.com>" rsa4096 cert,sign never
   gpg --batch --quick-add-key <PRIMARY_FINGERPRINT> rsa4096 sign 2y
   gpg --list-keys --keyid-format long                       # note the id of the [S] subkey
   gpg --keyserver hkps://keyserver.ubuntu.com --send-keys <PRIMARY_FINGERPRINT>
   ```

   Central finds the public key on the key server. Do not omit the `--send-keys` step. Send the
   key again each time that you add or extend a subkey. Keep the revocation certificate from
   `~/.gnupg/openpgp-revocs.d/` in a safe place.
4. **The `release` environment.** The release secrets are in the `release` environment, not in
   the repository. Only `v*` tags can use this environment, and each run needs your approval.
   Set the values with the GitHub CLI:

   ```shell
   gh secret set MAVEN_CENTRAL_USERNAME --env release
   gh secret set MAVEN_CENTRAL_PASSWORD --env release
   gh secret set SIGNING_KEY_PASSWORD --env release
   gpg --armor --export-secret-subkeys '<SUBKEY_ID>!' | gh secret set SIGNING_KEY --env release
   gh variable set SIGNING_KEY_ID --env release --body <LAST_8_HEX_DIGITS_OF_SUBKEY_ID>
   ```

   | Name | Type | Value |
   | --- | --- | --- |
   | `MAVEN_CENTRAL_USERNAME` | secret | user name of the token from step 2 |
   | `MAVEN_CENTRAL_PASSWORD` | secret | password of the token from step 2 |
   | `SIGNING_KEY` | secret | the signing subkey only (the `!` exports only that subkey) |
   | `SIGNING_KEY_PASSWORD` | secret | passphrase of the key |
   | `SIGNING_KEY_ID` | variable | the short id of the signing subkey, for example `78816AFC` |

## Releasing a version

1. Make sure that the `main` build passes and that the README gives the supported detekt version.
2. Make a signed tag and push it. Only administrators can make `v*` tags, and nobody can move or
   delete them after the push:

   ```shell
   git tag -s v0.1.0 -m "security-scanner 0.1.0"
   git push origin v0.1.0
   ```

3. The workflow runs `check` without access to the secrets.
4. Approve the `publish` job: open the workflow run and click *Review deployments*. The job then
   uploads the signed artifacts of all modules to the Central Portal with version `0.1.0` (the
   tag without `v`). After that, a separate job makes the GitHub release.
5. Open *Deployments* in the Central Portal. Examine the validated deployments and click
   **Publish**. Publish all of them, so that the modules of one version are released together.
   The version shows on Maven Central after a few minutes.

The build uses `publishToMavenCentral(automaticRelease = false)`, so step 5 is a manual safety
check. When releases are routine, set `automaticRelease = true` in `build.gradle.kts`. Then the
build publishes without the manual step.

## Publishing locally

```shell
./gradlew publishToMavenLocal      # unsigned snapshot in ~/.m2, for local tests of the plugin
```

To publish from your computer and not from CI, do these steps:

1. Put the same values in `~/.gradle/gradle.properties`. Use the names `mavenCentralUsername`,
   `mavenCentralPassword`, `signingInMemoryKey`, `signingInMemoryKeyId` and
   `signingInMemoryKeyPassword`.
2. Run `./gradlew publishToMavenCentral -Pversion=0.1.0`.
