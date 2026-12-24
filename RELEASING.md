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
3. **GPG signing key.** Central needs signed artifacts.

   ```shell
   gpg --quick-gen-key "Makan Sepehrifar <makan1869@users.noreply.github.com>" ed25519 sign 3y
   gpg --list-secret-keys --keyid-format short        # note the key id
   gpg --keyserver keyserver.ubuntu.com --send-keys <KEY_ID>
   gpg --armor --export-secret-keys <KEY_ID>          # the value for SIGNING_KEY
   ```

   You can use any email address in the user id of the key. Central finds the public key on the
   key server. Do not omit the `--send-keys` step.
4. **GitHub secrets.** In the repository, open *Settings* → *Secrets and variables* →
   *Actions*. Add these secrets:

   | Secret | Value |
   | --- | --- |
   | `MAVEN_CENTRAL_USERNAME` | user name of the token from step 2 |
   | `MAVEN_CENTRAL_PASSWORD` | password of the token from step 2 |
   | `SIGNING_KEY` | ASCII-armored private key from step 3 |
   | `SIGNING_KEY_PASSWORD` | passphrase of the key |

## Releasing a version

1. Make sure that the `main` build passes and that the README gives the supported detekt version.
2. Make the tag and push it:

   ```shell
   git tag v0.1.0
   git push origin v0.1.0
   ```

3. The workflow runs `check`. Then it uploads the signed artifacts of all modules to the Central
   Portal with version `0.1.0` (the tag without `v`). It also makes a GitHub release.
4. Open *Deployments* in the Central Portal. Examine the validated deployments and click
   **Publish**. Publish all of them, so that the modules of one version are released together.
   The version shows on Maven Central after a few minutes.

The build uses `publishToMavenCentral(automaticRelease = false)`, so step 4 is a manual safety
check. When releases are routine, set `automaticRelease = true` in `build.gradle.kts`. Then the
build publishes without the manual step.

## Publishing locally

```shell
./gradlew publishToMavenLocal      # unsigned snapshot in ~/.m2, for local tests of the plugin
```

To publish from your computer and not from CI, do these steps:

1. Put the same values in `~/.gradle/gradle.properties`. Use the names `mavenCentralUsername`,
   `mavenCentralPassword`, `signingInMemoryKey` and `signingInMemoryKeyPassword`.
2. Run `./gradlew publishToMavenCentral -Pversion=0.1.0`.
