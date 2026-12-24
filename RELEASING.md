# Releasing

Releases are published to Maven Central by the [Release workflow](.github/workflows/release.yml)
when a `v*` tag is pushed. All modules share one version and are released together:
`io.github.makan1869:security-scanner-core`, `-spring`, `-quarkus` and `-all`.

## One-time setup

1. **Central Portal account.** Sign in at <https://central.sonatype.com> with the `makan1869`
   GitHub account. The `io.github.makan1869` namespace is verified automatically for GitHub
   sign-ins; check it under *Namespaces*.
2. **User token.** In the Central Portal, open *View Account* → *Generate User Token*. This gives a
   username and password (not your login credentials).
3. **GPG signing key.** Central requires signed artifacts.

   ```shell
   gpg --quick-gen-key "Makan Sepehrifar <makan1869@users.noreply.github.com>" ed25519 sign 3y
   gpg --list-secret-keys --keyid-format short        # note the key id
   gpg --keyserver keyserver.ubuntu.com --send-keys <KEY_ID>
   gpg --armor --export-secret-keys <KEY_ID>          # the value for SIGNING_KEY
   ```

   Use any email you like in the key's user id. Central looks the public key up on the key
   server, so keep the `--send-keys` step.
4. **GitHub secrets.** In the repository, open *Settings* → *Secrets and variables* → *Actions* and
   add:

   | Secret | Value |
   | --- | --- |
   | `MAVEN_CENTRAL_USERNAME` | token username from step 2 |
   | `MAVEN_CENTRAL_PASSWORD` | token password from step 2 |
   | `SIGNING_KEY` | ASCII-armored private key from step 3 |
   | `SIGNING_KEY_PASSWORD` | passphrase of that key |

## Releasing a version

1. Make sure `main` is green and the README states the supported detekt version.
2. Tag and push:

   ```shell
   git tag v0.1.0
   git push origin v0.1.0
   ```

3. The workflow runs `check`, then uploads the signed artifacts of all modules to the Central Portal
   with version `0.1.0` (the tag without `v`), and creates a GitHub release.
4. Open *Deployments* in the Central Portal, review the validated deployment(s) and click **Publish**
   (publish all of them, so the modules of one version are released together).
   It takes a few minutes until the version appears on Maven Central.

The build uses `publishToMavenCentral(automaticRelease = false)`, so step 4 is a manual safety net.
Once releases are routine, switch it to `automaticRelease = true` in `build.gradle.kts` to publish
without the manual step.

## Publishing locally

```shell
./gradlew publishToMavenLocal      # unsigned snapshot in ~/.m2, for trying the plugin locally
```

To publish from your machine instead of CI, put the same values in `~/.gradle/gradle.properties`
as `mavenCentralUsername`, `mavenCentralPassword`, `signingInMemoryKey` and
`signingInMemoryKeyPassword`, then run `./gradlew publishToMavenCentral -Pversion=0.1.0`.
