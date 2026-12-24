package nl.makan1869.securityscanner.core.supplychain

import dev.detekt.api.Config
import dev.detekt.test.TestConfig
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class InsecureDependencyRepositoryTest {

  private val rule = InsecureDependencyRepository(Config.empty)
  private val local = InsecureDependencyRepository(TestConfig("reportMavenLocal" to true))
  private val remote = InsecureDependencyRepository(TestConfig("reportRemoteScripts" to true))

  @Test
  fun `reports maven with an http url`() {
    val code =
        """
        repositories {
            maven("http://repo.example.com/maven")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports url assigned with uri and setUrl and url`() {
    val code =
        """
        repositories {
            maven { url = uri("http://repo.example.com/maven") }
            maven { setUrl("http://repo.example.com/maven") }
            maven { url("http://repo.example.com/maven") }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `reports ivy and named url argument`() {
    val code =
        """
        repositories {
            ivy { url = uri("http://repo.example.com/ivy") }
            maven(url = "http://repo.example.com/maven")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports uppercase scheme and publishing repositories`() {
    val code =
        """
        publishing {
            repositories {
                maven { url = uri("HTTP://repo.example.com/maven") }
                maven { url = URI.create("http://repo.example.com/m") }
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports allowInsecureProtocol`() {
    val code =
        """
        repositories {
            maven {
                url = uri("https://repo.example.com/maven")
                isAllowInsecureProtocol = true
                allowInsecureProtocol = true
                setAllowInsecureProtocol(true)
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `allows https and local http`() {
    val code =
        """
        repositories {
            mavenCentral()
            maven("https://repo.example.com/maven")
            maven { url = uri("http://localhost:8081/repository") }
            maven { url = uri("http://127.0.0.1/repo") }
            maven { url = uri("https://repo.example.com"); isAllowInsecureProtocol = false }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report http urls outside repositories`() {
    val code =
        """
        val docs = uri("http://example.com/docs")
        fun other() = url("http://example.com")
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `reports jcenter in repositories`() {
    val code =
        """
        fun build() {
            repositories {
                jcenter()
                mavenCentral()
            }
            buildscript { repositories { jcenter() } }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report jcenter outside repositories`() {
    val code =
        """
        fun a() { jcenter() }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report mavenLocal by default`() {
    val code =
        """
        fun build() {
            repositories { mavenLocal() }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `reports mavenLocal with the option`() {
    val code =
        """
        fun build() {
            repositories { mavenLocal() }
            publishing { repositories { mavenLocal() } }
        }
        """
            .trimIndent()
    assertThat(local.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports http remote scripts`() {
    val code =
        """
        fun build() {
            apply(from = "http://example.com/a.gradle.kts")
            apply(from = uri("http://example.com/b.gradle.kts"))
            apply { from("http://example.com/c.gradle.kts") }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `does not report local or https scripts`() {
    val code =
        """
        fun build() {
            apply(from = "gradle/a.gradle.kts")
            apply(from = "http://localhost:8080/a.kts")
            apply(from = "https://example.com/a.kts")
            apply(plugin = "java")
            apply { plugin("java") }
            val x = foo.apply { from("http://example.com/c") }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `reports https remote scripts with the option`() {
    val code =
        """
        fun build() {
            apply(from = "https://example.com/a.gradle.kts")
            apply(from = "gradle/a.gradle.kts")
        }
        """
            .trimIndent()
    assertThat(remote.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports http in buildscript and pluginManagement`() {
    val code =
        """
        fun build() {
            buildscript { repositories { maven("http://repo.example.com") } }
            pluginManagement { repositories { maven { url = uri("http://repo.example.com") } } }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }
}
