package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import dev.detekt.test.TestConfig
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class ShellCommandWithoutAvailabilityTest {

  private val rule = ShellCommandWithoutAvailability(Config.empty)

  private fun lint(body: String, classAnnotation: String = "@ShellComponent") =
      rule.lint(
          """
          $classAnnotation
          class Commands {
              $body
          }
          """
              .trimIndent(),
          compile = false,
      )

  @Test
  fun `reports a privileged ShellMethod by method name`() {
    val findings = lint("""@ShellMethod("Delete") fun deleteUser(name: String) {}""")
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message)
        .startsWith("[A01:2025]")
        .contains("anyone with shell access")
  }

  @Test
  fun `reports a command named by the key attribute`() {
    assertThat(lint("""@ShellMethod(key = ["shutdown"]) fun quit() {}""")).hasSize(1)
    assertThat(lint("""@ShellMethod(key = "purge-all", value = "Clean") fun clean() {}"""))
        .hasSize(1)
  }

  @Test
  fun `reports Spring Shell 3 Command annotation`() {
    assertThat(lint("""@Command(command = "drop table") fun table() {}""")).hasSize(1)
    assertThat(lint("""@Command fun resetCache() {}""")).hasSize(1)
    assertThat(lint("""@Command("restart") fun r() {}""")).hasSize(1)
  }

  @Test
  fun `does not use the ShellMethod description as command name`() {
    assertThat(lint("""@ShellMethod("Delete everything") fun status() {}""")).isEmpty()
  }

  @Test
  fun `does not report harmless commands or other functions`() {
    assertThat(lint("""@ShellMethod("Show") fun list() {}""")).isEmpty()
    assertThat(lint("""fun deleteUser(name: String) {}""")).isEmpty()
  }

  @Test
  fun `accepts the availability naming convention`() {
    val body =
        """
        @ShellMethod fun deleteUser() {}
        fun deleteUserAvailability(): Availability = Availability.available()
        """
            .trimIndent()
    assertThat(lint(body)).isEmpty()
  }

  @Test
  fun `accepts a ShellMethodAvailability naming the command`() {
    val body =
        """
        @ShellMethod fun deleteUser() {}
        @ShellMethod(key = ["remove-all"]) fun wipe() {}
        @ShellMethodAvailability("delete-user", "remove-all")
        fun adminOnly(): Availability = Availability.available()
        """
            .trimIndent()
    assertThat(lint(body)).isEmpty()
  }

  @Test
  fun `accepts a ShellMethodAvailability for all commands`() {
    val body =
        """
        @ShellMethod fun deleteUser() {}
        @ShellMethodAvailability("*")
        fun adminOnly(): Availability = Availability.available()
        """
            .trimIndent()
    assertThat(lint(body)).isEmpty()
  }

  @Test
  fun `reports when the ShellMethodAvailability names other commands or none`() {
    val other =
        """
        @ShellMethod fun deleteUser() {}
        @ShellMethodAvailability("login")
        fun adminOnly(): Availability = Availability.available()
        """
            .trimIndent()
    assertThat(lint(other)).hasSize(1)
    val none =
        """
        @ShellMethod fun deleteUser() {}
        @ShellMethodAvailability
        fun adminOnly(): Availability = Availability.available()
        """
            .trimIndent()
    assertThat(lint(none)).hasSize(1)
  }

  @Test
  fun `accepts an availability provider`() {
    assertThat(lint("""@ShellMethod(availabilityProvider = "adminAvailability") fun stop() {}"""))
        .isEmpty()
    assertThat(
            lint("""@Command(command = "stop") @CommandAvailability(provider = "p") fun s() {}"""),
        )
        .isEmpty()
  }

  @Test
  fun `accepts method security on the method or the class`() {
    assertThat(lint("""@ShellMethod @PreAuthorize("hasRole('ADMIN')") fun deleteUser() {}"""))
        .isEmpty()
    assertThat(lint("""@ShellMethod @Secured("ROLE_ADMIN") fun deleteUser() {}""")).isEmpty()
    assertThat(lint("""@ShellMethod @RolesAllowed("ADMIN") fun deleteUser() {}""")).isEmpty()
    assertThat(lint("""@ShellMethod fun deleteUser() {}""", "@ShellComponent @PreAuthorize(\"x\")"))
        .isEmpty()
  }

  @Test
  fun `command name pattern is configurable`() {
    val custom = ShellCommandWithoutAvailability(TestConfig("commandNames" to "(?i)fetch.*"))
    val code =
        """
        class C {
            @ShellMethod fun fetchData() {}
            @ShellMethod fun deleteUser() {}
        }
        """
            .trimIndent()
    assertThat(custom.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `matches the verb only at a word boundary`() {
    val code =
        """
        class Commands {
            @ShellMethod("Show the address") fun address() = ""
            @ShellMethod("Show the settings") fun settings() = ""
            @ShellMethod("Run the report") fun runner() = ""
            @ShellMethod("Add a user") fun addUser(name: String) = Unit
            @ShellMethod(key = ["add-user"], value = "Add a user") fun register(name: String) = Unit
            @ShellMethod("Delete everything") fun delete() = Unit
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }
}
