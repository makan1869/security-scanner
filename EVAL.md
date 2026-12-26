# Projects for the security scanner evaluation

This file lists open source Kotlin projects on GitHub. Use it to build an evaluation of
security-scanner. The star counts are from 2026-12-25.

## Selection

- The candidates are the 1,000 repositories with the most stars and Kotlin as primary language.
- Android applications and Android-only libraries are not in the list.
- Archived repositories, curated lists, tutorials and repositories without source code are not in
  the list.
- The type comes from the build files and source directories. Nobody built or scanned the projects.

## Types

| Type | Meaning | Count in top 100 |
| --- | --- | ---: |
| Kotlin | Kotlin project without the frameworks below | 46 |
| Kotlin Multiplatform | Multiplatform library or application | 46 |
| Kotlin + Spring | Built on Spring | 5 |
| Kotlin + Ktor | Runs a Ktor server and is not multiplatform | 3 |
| Kotlin + Quarkus | Built on Quarkus | 0 |

The scanner does not have Ktor rules yet. Until then, only the core rules apply to Ktor code.

## Evaluation

Evaluate one project at a time. For each project, do these steps:

1. Scan the source code with the runner in `eval/runner`. See [Run a scan](#run-a-scan).
2. Examine each finding. Decide if it is a true positive or a false positive.
3. Fix the false positives that a rule can see in the PSI of one file. Add tests. Do not change the
   existing tests.
4. Make a draft pull request to `main` with the fixes. Get a review of the pull request. Fix the
   problems that the review finds. Finish this pull request before you start step 5.
5. Make pull requests on the repository of the project for the true positives. See
   [Pull requests on the scanned project](#pull-requests-on-the-scanned-project).
6. Add a row to the table below. Write the result in a section for the project.

### Run a scan

The runner uses the detekt CLI with only the security-scanner rule sets. It reads the source files
of the project. It does not run the build of the project, so no code of the project runs.

1. Publish the current rules to Maven Local. Run this command in the root of the repository:

   ```shell
   ./gradlew publishToMavenLocal
   ```

2. Clone the project into a new, empty directory outside the repository. A shallow clone is
   sufficient:

   ```shell
   git clone --depth 1 https://github.com/gotson/komga.git /tmp/eval/komga
   ```

3. Write down the commit of the clone. The table below needs it:

   ```shell
   git -C /tmp/eval/komga log -1 --format=%h
   ```

4. Run the scan. Give the root directory of the clone in `-Pinput`:

   ```shell
   ./gradlew -p eval/runner scan -Pinput=/tmp/eval/komga
   ```

5. Print the findings by rule and location:

   ```shell
   python3 -I eval/runner/summary.py eval/runner/build/reports/findings.sarif
   ```

The rules use their default configuration, so the excludes of each rule apply. Thus the scan does
not examine test sources.

The rules come from Maven Local. After you change a rule, run `publishToMavenLocal` again. Then
run the scan again to compare the findings. To use a different version of the rules, add
`-PrulesVersion=<version>` to the scan command.

The runner verifies its dependencies against `eval/runner/gradle/verification-metadata.xml`. The
file trusts the `io.github.makan1869` group, because the local snapshot changes at each publish.
When you change the detekt version in `eval/runner/build.gradle.kts`, update the checksums:

```shell
GRADLE_USER_HOME="$(mktemp -d)" ./gradlew -p eval/runner --write-verification-metadata sha256 \
  scan -Pinput=/tmp/eval/komga
```

### Pull requests on the scanned project

Make these pull requests only after the pull request on security-scanner is finished.

1. Read the security policy (`SECURITY.md`) and the contribution rules (`CONTRIBUTING.md`) of the
   project. Do not make a pull request when these rules forbid it. Examples are a rule against
   public reports of vulnerabilities, or a rule against changes from tools or assistants. Write
   the reason in the section for the project.
2. Make sure that each true positive is reachable. Find the path from an input, for example an
   HTTP request, to the code that the finding shows. Write down the steps to reach it. If a
   finding is correct but not reachable, do not make a pull request for it.
3. Make one draft pull request for each reachable finding. Keep the change as small as possible.
   Change only the code that is necessary for the fix.
4. In the description of the pull request, write these items:
   - The security problem.
   - How an attacker can reach the problem.
   - The fix.
5. Keep each pull request in draft. Get a review of each pull request before you mark it as ready.

### Results

| Date | Project | Commit | Findings before | Findings after | True positives | False positives left | Pull request |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| 2026-12-26 | [gotson/komga](https://github.com/gotson/komga) | `83356fe` | 42 | 25 | 10 | 15 | [#6](https://github.com/makan1869/security-scanner/pull/6) |

#### gotson/komga

- The fixed false positives are in ExceptionDetailsExposed (11), MissingRequestBodyValidation (2),
  HardcodedSecret (2), OpenRedirect (1) and CorsAllowsAnyOrigin (1).
- The true positives are in CsrfProtectionDisabled (3), LogInjection (4), ExceptionDetailsExposed
  (2) and SensitiveDataLogged (1).
- The false positives that are left need information from other files or data flow. The PSI rules
  cannot get this information. They are in MissingRequestBodyValidation (8),
  SecurityHeadersDisabled (3), CommandInjection (3) and SqlInjection (1).
- There are no pull requests on komga. Its `SECURITY.md` forbids public reports of
  vulnerabilities. It also closes reports from static analysis tools and AI without review. Its
  `CONTRIBUTING.md` closes pull requests from AI assistants without review.

## Top 100

| # | Owner | Repository | Stars | Type | Notes |
| ---: | --- | --- | ---: | --- | --- |
| 1 | JetBrains | [kotlin](https://github.com/JetBrains/kotlin) | 53,702 | Kotlin | Compiler and standard library |
| 2 | lysine-dev | [okhttp](https://github.com/lysine-dev/okhttp) | 47,143 | Kotlin Multiplatform | Was `square/okhttp` |
| 3 | alibaba | [p3c](https://github.com/alibaba/p3c) | 30,847 | Kotlin |  |
| 4 | JetBrains | [intellij-community](https://github.com/JetBrains/intellij-community) | 20,827 | Kotlin |  |
| 5 | amir1376 | [ab-download-manager](https://github.com/amir1376/ab-download-manager) | 20,059 | Kotlin Multiplatform | Desktop app, also has an Android target; Ktor server |
| 6 | JetBrains | [compose-multiplatform](https://github.com/JetBrains/compose-multiplatform) | 19,549 | Kotlin Multiplatform | UI framework |
| 7 | mobile-dev-inc | [Maestro](https://github.com/mobile-dev-inc/Maestro) | 16,852 | Kotlin + Ktor | Test tool for mobile and web apps |
| 8 | iamgio | [quarkdown](https://github.com/iamgio/quarkdown) | 16,450 | Kotlin Multiplatform | Ktor server for preview |
| 9 | mamoe | [mirai](https://github.com/mamoe/mirai) | 14,744 | Kotlin Multiplatform | Bot framework; Ktor server |
| 10 | ktorio | [ktor](https://github.com/ktorio/ktor) | 14,625 | Kotlin Multiplatform | The Ktor framework |
| 11 | Kotlin | [kotlinx.coroutines](https://github.com/Kotlin/kotlinx.coroutines) | 13,835 | Kotlin Multiplatform |  |
| 12 | coil-kt | [coil](https://github.com/coil-kt/coil) | 11,980 | Kotlin Multiplatform |  |
| 13 | YiiGuxing | [TranslationPlugin](https://github.com/YiiGuxing/TranslationPlugin) | 11,874 | Kotlin |  |
| 14 | tidain | [YunX-Desktop](https://github.com/tidain/YunX-Desktop) | 10,509 | Kotlin |  |
| 15 | JetBrains | [ideavim](https://github.com/JetBrains/ideavim) | 10,299 | Kotlin |  |
| 16 | square | [moshi](https://github.com/square/moshi) | 10,170 | Kotlin |  |
| 17 | InsertKoinIO | [koin](https://github.com/InsertKoinIO/koin) | 10,031 | Kotlin Multiplatform |  |
| 18 | subhra74 | [xdm](https://github.com/subhra74/xdm) | 9,434 | Kotlin |  |
| 19 | JetBrains | [Exposed](https://github.com/JetBrains/Exposed) | 9,302 | Kotlin | Has Spring Boot starters |
| 20 | lysine-dev | [okio](https://github.com/lysine-dev/okio) | 9,051 | Kotlin Multiplatform |  |
| 21 | javalin | [javalin](https://github.com/javalin/javalin) | 8,388 | Kotlin |  |
| 22 | detekt | [detekt](https://github.com/detekt/detekt) | 7,146 | Kotlin |  |
| 23 | ReactiveX | [RxKotlin](https://github.com/ReactiveX/RxKotlin) | 7,005 | Kotlin |  |
| 24 | gotson | [komga](https://github.com/gotson/komga) | 6,957 | Kotlin + Spring | Application; evaluated, see below |
| 25 | sqldelight | [sqldelight](https://github.com/sqldelight/sqldelight) | 6,907 | Kotlin Multiplatform |  |
| 26 | ktlint | [ktlint](https://github.com/ktlint/ktlint) | 6,806 | Kotlin |  |
| 27 | sourcerer-io | [sourcerer-app](https://github.com/sourcerer-io/sourcerer-app) | 6,733 | Kotlin |  |
| 28 | arrow-kt | [arrow](https://github.com/arrow-kt/arrow) | 6,586 | Kotlin Multiplatform | Has Ktor integration |
| 29 | Kotlin | [kotlinx.serialization](https://github.com/Kotlin/kotlinx.serialization) | 5,959 | Kotlin Multiplatform |  |
| 30 | mockk | [mockk](https://github.com/mockk/mockk) | 5,769 | Kotlin Multiplatform |  |
| 31 | tangshimin | [MuJing](https://github.com/tangshimin/MuJing) | 5,002 | Kotlin |  |
| 32 | AlmasB | [FXGL](https://github.com/AlmasB/FXGL) | 4,890 | Kotlin |  |
| 33 | kotest | [kotest](https://github.com/kotest/kotest) | 4,797 | Kotlin Multiplatform | Has Spring and Ktor extensions |
| 34 | JetBrains | [koog](https://github.com/JetBrains/koog) | 4,698 | Kotlin Multiplatform | Has Spring Boot and Ktor integrations |
| 35 | izhangzhihao | [intellij-rainbow-brackets](https://github.com/izhangzhihao/intellij-rainbow-brackets) | 4,672 | Kotlin |  |
| 36 | kittinunf | [fuel](https://github.com/kittinunf/fuel) | 4,644 | Kotlin Multiplatform |  |
| 37 | embabel | [embabel-agent](https://github.com/embabel/embabel-agent) | 4,593 | Kotlin + Spring | Framework on Spring Boot |
| 38 | phodal | [auto-dev](https://github.com/phodal/auto-dev) | 4,561 | Kotlin Multiplatform | Ktor server module |
| 39 | mikepenz | [AboutLibraries](https://github.com/mikepenz/AboutLibraries) | 4,536 | Kotlin Multiplatform |  |
| 40 | intellij-rust | [intellij-rust](https://github.com/intellij-rust/intellij-rust) | 4,521 | Kotlin |  |
| 41 | square | [wire](https://github.com/square/wire) | 4,441 | Kotlin Multiplatform |  |
| 42 | GradleUp | [shadow](https://github.com/GradleUp/shadow) | 4,241 | Kotlin |  |
| 43 | square | [kotlinpoet](https://github.com/square/kotlinpoet) | 4,158 | Kotlin Multiplatform |  |
| 44 | corda | [corda](https://github.com/corda/corda) | 4,076 | Kotlin |  |
| 45 | apollographql | [apollo-kotlin](https://github.com/apollographql/apollo-kotlin) | 3,970 | Kotlin Multiplatform | GraphQL client |
| 46 | TermoraDev | [termora](https://github.com/TermoraDev/termora) | 3,865 | Kotlin |  |
| 47 | Kotlin | [dokka](https://github.com/Kotlin/dokka) | 3,824 | Kotlin |  |
| 48 | JetBrains | [intellij-platform-plugin-template](https://github.com/JetBrains/intellij-platform-plugin-template) | 3,771 | Kotlin |  |
| 49 | Tencent-TDS | [KuiklyUI](https://github.com/Tencent-TDS/KuiklyUI) | 3,677 | Kotlin Multiplatform |  |
| 50 | Kotlin | [kotlin-lsp](https://github.com/Kotlin/kotlin-lsp) | 3,565 | Kotlin |  |
| 51 | google | [ksp](https://github.com/google/ksp) | 3,482 | Kotlin |  |
| 52 | MobileNativeFoundation | [Store](https://github.com/MobileNativeFoundation/Store) | 3,435 | Kotlin Multiplatform |  |
| 53 | Netflix | [dgs-framework](https://github.com/Netflix/dgs-framework) | 3,403 | Kotlin + Spring | Library for Spring Boot |
| 54 | kosi-libs | [Kodein](https://github.com/kosi-libs/Kodein) | 3,338 | Kotlin Multiplatform | Has Ktor integration |
| 55 | Tinder | [Scarlet](https://github.com/Tinder/Scarlet) | 3,255 | Kotlin |  |
| 56 | patrykandpatrick | [vico](https://github.com/patrykandpatrick/vico) | 3,218 | Kotlin Multiplatform |  |
| 57 | wuseal | [JsonToKotlinClass](https://github.com/wuseal/JsonToKotlinClass) | 3,180 | Kotlin |  |
| 58 | mockito | [mockito-kotlin](https://github.com/mockito/mockito-kotlin) | 3,155 | Kotlin |  |
| 59 | jitsi | [jitsi-videobridge](https://github.com/jitsi/jitsi-videobridge) | 3,118 | Kotlin |  |
| 60 | oshai | [kotlin-logging](https://github.com/oshai/kotlin-logging) | 3,109 | Kotlin Multiplatform |  |
| 61 | korlibs | [korge](https://github.com/korlibs/korge) | 3,090 | Kotlin Multiplatform |  |
| 62 | adrielcafe | [voyager](https://github.com/adrielcafe/voyager) | 3,089 | Kotlin Multiplatform |  |
| 63 | ajalt | [clikt](https://github.com/ajalt/clikt) | 3,028 | Kotlin Multiplatform |  |
| 64 | ingokegel | [jclasslib](https://github.com/ingokegel/jclasslib) | 3,003 | Kotlin |  |
| 65 | JetpackDuba | [Gitnuro](https://github.com/JetpackDuba/Gitnuro) | 2,906 | Kotlin |  |
| 66 | arkivanov | [Decompose](https://github.com/arkivanov/Decompose) | 2,892 | Kotlin Multiplatform |  |
| 67 | cashapp | [turbine](https://github.com/cashapp/turbine) | 2,869 | Kotlin Multiplatform |  |
| 68 | Kotlin | [kotlinx-datetime](https://github.com/Kotlin/kotlinx-datetime) | 2,829 | Kotlin Multiplatform |  |
| 69 | http4k | [http4k](https://github.com/http4k/http4k) | 2,797 | Kotlin | HTTP toolkit |
| 70 | JakeWharton | [mosaic](https://github.com/JakeWharton/mosaic) | 2,780 | Kotlin Multiplatform |  |
| 71 | LouisCAD | [Splitties](https://github.com/LouisCAD/Splitties) | 2,572 | Kotlin Multiplatform |  |
| 72 | TencentBlueKing | [bk-ci](https://github.com/TencentBlueKing/bk-ci) | 2,545 | Kotlin + Spring | CI server |
| 73 | CCBlueX | [LiquidBounce](https://github.com/CCBlueX/LiquidBounce) | 2,479 | Kotlin + Ktor | Minecraft mod with an embedded Ktor server |
| 74 | kotlin-orm | [ktorm](https://github.com/kotlin-orm/ktorm) | 2,341 | Kotlin |  |
| 75 | varabyte | [kobweb](https://github.com/varabyte/kobweb) | 2,257 | Kotlin Multiplatform |  |
| 76 | cashapp | [molecule](https://github.com/cashapp/molecule) | 2,257 | Kotlin Multiplatform |  |
| 77 | russhwolf | [multiplatform-settings](https://github.com/russhwolf/multiplatform-settings) | 2,249 | Kotlin Multiplatform |  |
| 78 | spekframework | [spek](https://github.com/spekframework/spek) | 2,216 | Kotlin Multiplatform |  |
| 79 | autonomousapps | [dependency-analysis-gradle-plugin](https://github.com/autonomousapps/dependency-analysis-gradle-plugin) | 2,205 | Kotlin |  |
| 80 | JetBrains | [skiko](https://github.com/JetBrains/skiko) | 2,194 | Kotlin Multiplatform |  |
| 81 | JakeWharton | [diffuse](https://github.com/JakeWharton/diffuse) | 2,193 | Kotlin |  |
| 82 | compose-miuix-ui | [miuix](https://github.com/compose-miuix-ui/miuix) | 2,144 | Kotlin Multiplatform |  |
| 83 | oss-review-toolkit | [ort](https://github.com/oss-review-toolkit/ort) | 2,132 | Kotlin |  |
| 84 | kscripting | [kscript](https://github.com/kscripting/kscript) | 2,117 | Kotlin |  |
| 85 | Foso | [Ktorfit](https://github.com/Foso/Ktorfit) | 2,104 | Kotlin Multiplatform |  |
| 86 | Leon406 | [ToolsFx](https://github.com/Leon406/ToolsFx) | 2,085 | Kotlin |  |
| 87 | fwcd | [kotlin-language-server](https://github.com/fwcd/kotlin-language-server) | 2,050 | Kotlin |  |
| 88 | cashapp | [redwood](https://github.com/cashapp/redwood) | 2,026 | Kotlin Multiplatform |  |
| 89 | lavalink-devs | [Lavalink](https://github.com/lavalink-devs/Lavalink) | 1,943 | Kotlin + Spring | Server application |
| 90 | carlrobertoh | [ProxyAI](https://github.com/carlrobertoh/ProxyAI) | 1,940 | Kotlin |  |
| 91 | dzikoysk | [reposilite](https://github.com/dzikoysk/reposilite) | 1,934 | Kotlin |  |
| 92 | intellij-elixir | [intellij-elixir](https://github.com/intellij-elixir/intellij-elixir) | 1,899 | Kotlin |  |
| 93 | MohamedRejeb | [compose-rich-editor](https://github.com/MohamedRejeb/compose-rich-editor) | 1,878 | Kotlin Multiplatform |  |
| 94 | cbeust | [klaxon](https://github.com/cbeust/klaxon) | 1,858 | Kotlin |  |
| 95 | aallam | [openai-kotlin](https://github.com/aallam/openai-kotlin) | 1,854 | Kotlin Multiplatform |  |
| 96 | minecraft-dev | [MinecraftDev](https://github.com/minecraft-dev/MinecraftDev) | 1,838 | Kotlin |  |
| 97 | EmmyLua | [IntelliJ-EmmyLua](https://github.com/EmmyLua/IntelliJ-EmmyLua) | 1,834 | Kotlin |  |
| 98 | PortSwigger | [turbo-intruder](https://github.com/PortSwigger/turbo-intruder) | 1,833 | Kotlin |  |
| 99 | doyensec | [inql](https://github.com/doyensec/inql) | 1,830 | Kotlin + Ktor | Burp extension with an embedded Ktor server |
| 100 | tuanchauict | [MonoSketch](https://github.com/tuanchauict/MonoSketch) | 1,829 | Kotlin Multiplatform |  |

## Additional server projects

The top 100 contains few server applications and no Quarkus project. Add these projects to the
evaluation to test the framework rules. They are not in the top 100. The list is a manual
selection, not a complete ranking.

| # | Owner | Repository | Stars | Type | Notes |
| ---: | --- | --- | ---: | --- | --- |
| 1 | platonai | [Browser4](https://github.com/platonai/Browser4) | 1,207 | Kotlin + Spring | Application; also has Ktor |
| 2 | adobe | [S3Mock](https://github.com/adobe/S3Mock) | 1,198 | Kotlin + Spring | S3 mock server |
| 3 | gameyfin | [gameyfin](https://github.com/gameyfin/gameyfin) | 1,186 | Kotlin + Spring | Web application |
| 4 | zalando | [zally](https://github.com/zalando/zally) | 946 | Kotlin + Spring | API linter service |
| 5 | spring-petclinic | [spring-petclinic-kotlin](https://github.com/spring-petclinic/spring-petclinic-kotlin) | 397 | Kotlin + Spring | Sample application |
| 6 | Ahoo-Wang | [Wow](https://github.com/Ahoo-Wang/Wow) | 304 | Kotlin + Spring | Framework on Spring |
| 7 | JetBrains | [kotlin-compiler-server](https://github.com/JetBrains/kotlin-compiler-server) | 284 | Kotlin + Spring | Server that runs user code |
| 8 | F43nd1r | [Acrarium](https://github.com/F43nd1r/Acrarium) | 233 | Kotlin + Spring | Web backend |
| 9 | opexdev | [core](https://github.com/opexdev/core) | 139 | Kotlin + Spring | Exchange microservices |
| 10 | ZOOT-Plus | [ZootPlusBackend](https://github.com/ZOOT-Plus/ZootPlusBackend) | 96 | Kotlin + Spring | Web backend |
| 11 | soybeanjs | [soybean-admin-quarkus](https://github.com/soybeanjs/soybean-admin-quarkus) | 296 | Kotlin + Quarkus | Admin backend scaffold |
| 12 | JiRaska | [open-bank-oss](https://github.com/JiRaska/open-bank-oss) | 48 | Kotlin + Quarkus | Banking microservices |
| 13 | wesleyfuchter | [cqrs-quarkus-kafka](https://github.com/wesleyfuchter/cqrs-quarkus-kafka) | 42 | Kotlin + Quarkus | Sample, old |
| 14 | u-ways | [kotlin-quarkus-realworld-example-app](https://github.com/u-ways/kotlin-quarkus-realworld-example-app) | 37 | Kotlin + Quarkus | Sample, old |
| 15 | FAForever | [faf-user-service](https://github.com/FAForever/faf-user-service) | 3 | Kotlin + Quarkus | OAuth login backend |
| 16 | raharrison | [kotlin-ktor-exposed-starter](https://github.com/raharrison/kotlin-ktor-exposed-starter) | 589 | Kotlin + Ktor | Starter service |
| 17 | dogbin | [dogbin](https://github.com/dogbin/dogbin) | 371 | Kotlin + Ktor | Web application |
| 18 | ESchouten | [CleanArchitecture](https://github.com/ESchouten/CleanArchitecture) | 352 | Kotlin + Ktor | Backend sample |
| 19 | youcci | [playport](https://github.com/youcci/playport) | 333 | Kotlin + Ktor | Server application |
| 20 | nomisRev | [ktor-arrow-example](https://github.com/nomisRev/ktor-arrow-example) | 307 | Kotlin + Ktor | Sample application |
| 21 | Rudge | [kotlin-ktor-realworld-example-app](https://github.com/Rudge/kotlin-ktor-realworld-example-app) | 179 | Kotlin + Ktor | Sample application |
| 22 | piashcse | [ktor-E-Commerce](https://github.com/piashcse/ktor-E-Commerce) | 172 | Kotlin + Ktor | Backend application |
| 23 | csieflyman | [multi-projects-architecture-with-Ktor](https://github.com/csieflyman/multi-projects-architecture-with-Ktor) | 93 | Kotlin + Ktor | Sample application |
| 24 | EpiLink | [EpiLink](https://github.com/EpiLink/EpiLink) | 63 | Kotlin + Ktor | Web application, old |
| 25 | aruppi | [aruppi-api](https://github.com/aruppi/aruppi-api) | 49 | Kotlin + Ktor | API server |
