package nl.makan1869.securityscanner.rules.supplychain

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class DynamicDependencyVersionTest {

  private val rule = DynamicDependencyVersion(Config.empty)

  @Test
  fun `reports plus and prefix versions`() {
    val code =
        """
        dependencies {
            implementation("org.example:lib:+")
            api("org.example:lib:1.+")
            testImplementation("org.example:lib:2.3.+")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `reports latest keywords`() {
    val code =
        """
        dependencies {
            runtimeOnly("org.example:lib:latest.release")
            compileOnly("org.example:lib:latest.integration")
            kapt("org.example:lib:latest.milestone")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `reports version ranges`() {
    val code =
        """
        dependencies {
            implementation("org.example:lib:[1.0,2.0)")
            ksp("org.example:lib:(1.0,]")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports platform wrappers and classpath`() {
    val code =
        """
        dependencies {
            implementation(platform("org.example:bom:+"))
            testRuntimeOnly(enforcedPlatform("org.example:bom:1.+"))
            classpath("org.example:plugin:latest.release")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `reports version constraints and named version`() {
    val code =
        """
        dependencies {
            implementation("org.example:lib") { version { strictly("+") } }
            implementation("org.example:lib") { version { require("latest.release") } }
            implementation(group = "org.example", name = "lib", version = "1.+")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `reports a classifier and extension after a dynamic version`() {
    val code =
        """
        dependencies {
            developmentOnly("org.example:lib:+@jar")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report fixed versions`() {
    val code =
        """
        dependencies {
            implementation("org.example:lib:1.2.3")
            implementation("org.example:lib")
            implementation("org.example:lib:${'$'}version")
            implementation("org.example:lib:1.0+beta")
            implementation(libs.example)
            implementation(platform("org.example:bom:2.0"))
            implementation("org.example:lib") { version { strictly("1.2.3") } }
            implementation(project(":other"))
            annotationProcessor("org.example:lib:3.1.0")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report other calls with dynamic looking strings`() {
    val code =
        """
        fun a() {
            println("org.example:lib:+")
            other("org.example:lib:+")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }
}
