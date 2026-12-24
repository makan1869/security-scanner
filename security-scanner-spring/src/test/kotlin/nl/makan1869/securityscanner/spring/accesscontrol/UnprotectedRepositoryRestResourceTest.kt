package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class UnprotectedRepositoryRestResourceTest {

  private val rule = UnprotectedRepositoryRestResource(Config.empty)

  @Test
  fun `reports an exported repository without method security`() {
    val code =
        """
        @RepositoryRestResource(path = "users")
        interface UserRepository : CrudRepository<User, Long>
        """
            .trimIndent()
    val findings = rule.lint(code, compile = false)
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A01:2025]").contains("UserRepository")
  }

  @Test
  fun `reports a bare annotation and exported true`() {
    val code =
        """
        @RepositoryRestResource
        interface A : CrudRepository<User, Long>
        @RepositoryRestResource(exported = true)
        interface B : CrudRepository<User, Long>
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `ignores repositories that are not exported`() {
    val code =
        """
        @RepositoryRestResource(exported = false)
        interface UserRepository : CrudRepository<User, Long>
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `ignores interface level method security`() {
    listOf(
            "PreAuthorize(\"hasRole('ADMIN')\")",
            "PostAuthorize(\"true\")",
            "Secured(\"ROLE_A\")",
            "RolesAllowed(\"A\")",
        )
        .forEach { annotation ->
          val code =
              "@RepositoryRestResource\n@$annotation\ninterface R : CrudRepository<User, Long>"
          assertThat(rule.lint(code, compile = false)).describedAs(annotation).isEmpty()
        }
  }

  @Test
  fun `ignores method level security`() {
    val code =
        """
        @RepositoryRestResource
        interface UserRepository : CrudRepository<User, Long> {
            @PreAuthorize("hasRole('ADMIN')")
            override fun deleteById(id: Long)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `ignores plain repositories and classes`() {
    val code =
        """
        interface UserRepository : CrudRepository<User, Long>
        @RepositoryRestResource
        class NotAnInterface
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
