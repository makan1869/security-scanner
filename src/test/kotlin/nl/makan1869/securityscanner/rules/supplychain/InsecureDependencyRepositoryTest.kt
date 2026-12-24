package nl.makan1869.securityscanner.rules.supplychain

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class InsecureDependencyRepositoryTest {

  private val rule = InsecureDependencyRepository(Config.empty)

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
}
