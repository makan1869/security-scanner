package nl.makan1869.securityscanner.architecture

import dev.detekt.api.Config
import dev.detekt.test.lint
import dev.detekt.test.utils.compileForTest
import java.nio.file.Path
import kotlin.io.path.createDirectories
import kotlin.io.path.writeText
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

class ModuleDependencyTest {

  private val rule = ModuleDependency(Config.empty)

  @TempDir private lateinit var repo: Path

  private fun lintFileAt(path: String, code: String) =
      rule.lint(
          compileForTest(
              repo.resolve(path).apply {
                parent.createDirectories()
                writeText(code)
              },
          ),
      )

  @Test
  fun `allows a rule module to depend on core`() {
    val findings =
        lintFileAt(
            "security-scanner-spring/build.gradle.kts",
            """
            dependencies {
                implementation(project(":security-scanner-core"))
                implementation(projects.securityScannerCore)
            }
            """
                .trimIndent(),
        )
    assertThat(findings).isEmpty()
  }

  @Test
  fun `reports a rule module depending on another rule module`() {
    val findings =
        lintFileAt(
            "security-scanner-spring/build.gradle.kts",
            """
            dependencies {
                implementation(project(":security-scanner-quarkus"))
                implementation(projects.securityScannerQuarkus)
            }
            """
                .trimIndent(),
        )
    assertThat(findings).hasSize(2)
    assertThat(findings.first().message)
        .isEqualTo(
            "Module 'security-scanner-spring' depends on 'security-scanner-quarkus'; " +
                "only security-scanner-core is allowed.",
        )
  }

  @Test
  fun `reports core depending on any module`() {
    val findings =
        lintFileAt(
            "security-scanner-core/build.gradle.kts",
            """
            dependencies { implementation(project(":security-scanner-spring")) }
            """
                .trimIndent(),
        )
    assertThat(findings.single().message).endsWith("it must not depend on other modules.")
  }

  @Test
  fun `allows the aggregator to depend on every module`() {
    val findings =
        lintFileAt(
            "security-scanner-all/build.gradle.kts",
            """
            dependencies {
                api(project(":security-scanner-core"))
                api(project(":security-scanner-spring"))
                api(project(":security-scanner-quarkus"))
            }
            """
                .trimIndent(),
        )
    assertThat(findings).isEmpty()
  }

  @Test
  fun `reports imports from another rule module`() {
    val findings =
        lintFileAt(
            "security-scanner-quarkus/src/main/kotlin/nl/makan1869/securityscanner/quarkus/X.kt",
            """
            package nl.makan1869.securityscanner.quarkus

            import nl.makan1869.securityscanner.SecurityRule
            import nl.makan1869.securityscanner.core.injection.SqlInjection
            import nl.makan1869.securityscanner.psi.calleeName
            import nl.makan1869.securityscanner.spring.SpringRequestHandlers
            """
                .trimIndent(),
        )
    assertThat(findings.single().message)
        .isEqualTo(
            "Module 'security-scanner-quarkus' imports from 'security-scanner-spring'; " +
                "only security-scanner-core is allowed.",
        )
  }

  @Test
  fun `reports core importing from a rule module`() {
    val findings =
        lintFileAt(
            "security-scanner-core/src/main/kotlin/nl/makan1869/securityscanner/core/X.kt",
            """
            package nl.makan1869.securityscanner.core

            import nl.makan1869.securityscanner.spring.SpringRequestHandlers
            """
                .trimIndent(),
        )
    assertThat(findings).hasSize(1)
  }

  @Test
  fun `ignores files outside the configured modules and unrelated project calls`() {
    assertThat(
            lintFileAt(
                "build-logic/build.gradle.kts",
                """dependencies { implementation(project(":security-scanner-spring")) }""",
            ),
        )
        .isEmpty()
    assertThat(
            lintFileAt(
                "security-scanner-spring/src/main/kotlin/X.kt",
                """fun f(project: (String) -> Unit) = project(":security-scanner-quarkus")""",
            ),
        )
        .isEmpty()
  }
}
