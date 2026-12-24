package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class CommandInjectionTest {

  private val rule = CommandInjection(Config.empty)

  private fun lint(code: String) = rule.lint(code, compile = false)

  @Test
  fun `reports Runtime exec with dynamic command`() {
    val code =
        """
        fun f(dir: String) {
            Runtime.getRuntime().exec("ls ${'$'}dir")
            Runtime.getRuntime().exec(arrayOf("ls", dir))
            Runtime.getRuntime().exec(dir)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(3)
  }

  @Test
  fun `reports ProcessBuilder with dynamic arguments`() {
    val code =
        """
        fun f(host: String, args: List<String>) {
            ProcessBuilder("ping", host)
            ProcessBuilder(listOf("ping", "-c", host))
            ProcessBuilder(args)
            ProcessBuilder("ls").command("ls", host)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(4)
  }

  @Test
  fun `reports shell invocation with a stronger message`() {
    val code =
        """
        fun f(host: String) {
            ProcessBuilder("sh", "-c", "ping ${'$'}host")
            Runtime.getRuntime().exec("bash -c ${'$'}host")
        }
        """
            .trimIndent()
    val findings = lint(code)
    assertThat(findings).hasSize(2)
    assertThat(findings).allSatisfy { assertThat(it.message).contains("shell") }
  }

  @Test
  fun `uses the weaker message without a shell`() {
    val findings = lint("fun f(h: String) { ProcessBuilder(\"ping\", h) }")
    assertThat(findings.single().message).doesNotContain("shell")
  }

  @Test
  fun `does not report constant commands`() {
    val code =
        """
        const val TOOL = "git"
        fun f() {
            Runtime.getRuntime().exec("ls -l")
            Runtime.getRuntime().exec(arrayOf("ls", "-l"))
            ProcessBuilder("sh", "-c", "echo hi")
            ProcessBuilder(TOOL, "status")
            val cmd = listOf("git", "log")
            ProcessBuilder(cmd)
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `does not report unrelated exec and command calls`() {
    val code =
        """
        fun f(pool: Executor, x: String, req: Request) {
            pool.exec(x)
            req.command(x)
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `reports commons exec and zt exec`() {
    val code =
        """
        import org.apache.commons.exec.CommandLine
        import org.zeroturnaround.exec.ProcessExecutor

        fun f(host: String, cmd: String) {
            CommandLine.parse("ping ${'$'}host")
            CommandLine.parse(cmd)
            ProcessExecutor().command("ping", host)
            ProcessExecutor().commandSplit("ping ${'$'}host")
            executor.commandSplit(cmd)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(5)
  }

  @Test
  fun `does not report safe commons exec and zt exec usage`() {
    val code =
        """
        import org.apache.commons.exec.CommandLine
        import org.zeroturnaround.exec.ProcessExecutor

        fun f(host: String) {
            CommandLine.parse("ls -l")
            CommandLine("ping").addArgument(host)
            ProcessExecutor().command("ls", "-l")
            ProcessExecutor().commandSplit("ls -l")
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `does not report look-alikes without the import`() {
    val code =
        """
        fun f(host: String, parser: Parser) {
            CommandLine.parse("ping ${'$'}host")
            LocalDate.parse(host)
            parser.commandSplit(host)
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }
}
