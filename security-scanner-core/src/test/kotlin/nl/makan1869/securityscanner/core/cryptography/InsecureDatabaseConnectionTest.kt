package nl.makan1869.securityscanner.core.cryptography

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class InsecureDatabaseConnectionTest {

  private val rule = InsecureDatabaseConnection(Config.empty)

  private fun lint(code: String) = rule.lint(code, compile = false)

  @Test
  fun `reports insecure settings`() {
    val urls =
        listOf(
            "jdbc:postgresql://db.example.com/app?sslmode=disable",
            "jdbc:postgresql://db.example.com/app?sslmode=allow",
            "jdbc:mysql://db.example.com/app?useSSL=false",
            "jdbc:mysql://db.example.com/app?a=b&requireSSL=false",
            "jdbc:sqlserver://db.example.com;databaseName=x;encrypt=false",
            "jdbc:sqlserver://db.example.com;trustServerCertificate=true",
            "jdbc:postgresql://db.example.com/app?ssl=false",
            "mongodb://db.example.com/?tls=false",
            "mongodb+srv://db.example.com/?tlsInsecure=true",
            "mongodb://db.example.com/?tlsAllowInvalidCertificates=true",
            "jdbc:mysql://db.example.com/app?verifyServerCertificate=false",
        )
    urls.forEach { url ->
      val findings = lint("""val url = "$url"""")
      assertThat(findings).describedAs(url).hasSize(1)
      assertThat(findings.single().message).startsWith("[A04:2025]").doesNotContain("example.com")
    }
  }

  @Test
  fun `reports templates and concatenation`() {
    assertThat(lint("""val u = "jdbc:mysql://${'$'}host/app?useSSL=false"""")).hasSize(1)
    assertThat(lint("""val u = "jdbc:mysql://db/app?" + "useSSL=false"""")).hasSize(1)
    assertThat(lint("""val u = "jdbc:mysql://" + host + "/app?useSSL=false"""")).hasSize(1)
  }

  @Test
  fun `does not report secure local or unrelated urls`() {
    val urls =
        listOf(
            "jdbc:postgresql://db.example.com/app?sslmode=require",
            "jdbc:postgresql://localhost/app?sslmode=disable",
            "jdbc:mysql://127.0.0.1/app?useSSL=false",
            "jdbc:h2:mem:test;ssl=false",
            "jdbc:hsqldb:mem:x;encrypt=false",
            "jdbc:derby:memory:x;ssl=false",
            "https://example.com/?useSSL=false",
            "useSSL=false",
        )
    urls.forEach { assertThat(lint("""val url = "$it"""")).describedAs(it).isEmpty() }
  }

  @Test
  fun `reports a literal password`() {
    val findings =
        lint("""fun f(url: String) { DriverManager.getConnection(url, "app", "hunter2") }""")
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).doesNotContain("hunter2")
  }

  @Test
  fun `does not report a password from elsewhere`() {
    assertThat(lint("""fun f(url: String) { DriverManager.getConnection(url, "app", pw) }"""))
        .isEmpty()
    assertThat(lint("""fun f(url: String) { DriverManager.getConnection(url) }""")).isEmpty()
    assertThat(lint("""fun f(url: String) { pool.getConnection(url, "app", "x") }""")).isEmpty()
  }
}
