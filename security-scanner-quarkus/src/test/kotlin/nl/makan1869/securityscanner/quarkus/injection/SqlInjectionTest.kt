package nl.makan1869.securityscanner.quarkus.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class SqlInjectionTest {

  private val rule = SqlInjection(Config.empty)

  private fun lint(body: String) =
      rule.lint(
          """
          class C {
              fun run(name: String) {
                  $body
              }
          }
          """
              .trimIndent(),
          compile = false,
      )

  @Test
  fun `reports dynamic queries on a Panache entity companion`() {
    val findings = lint("""Person.find("name = '${'$'}name'")""")
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A05:2025]")
    assertThat(lint("""Person.list("name = '" + name + "'")""")).hasSize(1)
    assertThat(lint("""Person.delete("name = ${'$'}name")""")).hasSize(1)
    assertThat(lint("""Person.update("name = ${'$'}name")""")).hasSize(1)
    assertThat(lint("""Person.count("name = ${'$'}name")""")).hasSize(1)
    assertThat(lint("""Person.stream("name = ${'$'}name")""")).hasSize(1)
  }

  @Test
  fun `reports dynamic queries on a repository`() {
    assertThat(lint("""personRepository.find("name = ${'$'}name")""")).hasSize(1)
    assertThat(lint("""repo.find("name = ${'$'}name")""")).isEmpty()
    assertThat(lint("""personRepo.find("name = ${'$'}name")""")).hasSize(1)
  }

  @Test
  fun `reports a local val passed on`() {
    val findings = lint("""val q = "name = '${'$'}name'"; Person.find(q)""")
    assertThat(findings).hasSize(1)
  }

  @Test
  fun `reports find without receiver in a Panache class`() {
    val code =
        """
        class PersonRepository : PanacheRepository<Person> {
            fun byName(name: String) = find("name = '${'$'}name'")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
    val companion =
        """
        class Person {
            companion object : PanacheCompanion<Person> {
                fun byName(name: String) = list("name = " + name)
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(companion, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report find without receiver in an ordinary class`() {
    val code =
        """
        class Finder {
            fun byName(name: String) = find("name = '${'$'}name'")
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports the Vert x SQL client`() {
    assertThat(lint("""pool.query("SELECT * FROM t WHERE n = '${'$'}name'").execute()"""))
        .hasSize(1)
    assertThat(lint("""client.preparedQuery("SELECT * FROM t WHERE n = " + name)""")).hasSize(1)
    assertThat(lint("""connection.query("SELECT ${'$'}name")""")).hasSize(1)
  }

  @Test
  fun `does not report parameterized or constant queries`() {
    assertThat(lint("""Person.find("name = ?1", name)""")).isEmpty()
    assertThat(lint("""Person.find("name = :name", Parameters.with("name", name))""")).isEmpty()
    assertThat(
            lint("""pool.preparedQuery("SELECT * FROM t WHERE n = $1").execute(Tuple.of(name))"""),
        )
        .isEmpty()
  }

  @Test
  fun `does not report collection lambdas`() {
    assertThat(lint("""list.find { it == name }; Person.count { it > 1 }""")).isEmpty()
    assertThat(lint("""Person.stream("${'$'}name")""")).isEmpty()
  }

  @Test
  fun `does not report const val templates`() {
    val code =
        """
        const val TABLE = "t"
        class C {
            fun run() { Person.find("FROM ${'$'}TABLE") }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report Spring style or core sinks`() {
    assertThat(lint("""jdbcTemplate.query("SELECT * FROM t WHERE n = '${'$'}name'", mapper)"""))
        .isEmpty()
    assertThat(lint("""jdbcTemplate.update("DELETE FROM t WHERE n = '${'$'}name'")""")).isEmpty()
    assertThat(lint("""em.createQuery("FROM P WHERE n = '${'$'}name'")""")).isEmpty()
  }
}
