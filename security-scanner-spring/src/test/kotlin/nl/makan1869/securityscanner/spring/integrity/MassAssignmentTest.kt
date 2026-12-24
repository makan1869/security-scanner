package nl.makan1869.securityscanner.spring.integrity

import dev.detekt.api.Config
import dev.detekt.test.TestConfig
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class MassAssignmentTest {

  private val rule = MassAssignment(Config.empty)

  private fun handler(parameter: String, declarations: String = ""): String =
      """
      $declarations
      class UserController {
          @PostMapping("/users")
          fun create($parameter) = service.create()
      }
      """
          .trimIndent()

  @Test
  fun `reports a request body bound to a JPA entity`() {
    val findings =
        rule.lint(
            handler("@RequestBody user: User", "@Entity\nclass User(var id: Long)"),
            compile = false,
        )
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A08:2025]").contains("'user'")
  }

  @Test
  fun `reports other entity annotations`() {
    listOf("Document", "Table", "Node", "RedisHash").forEach { annotation ->
      val code = handler("@ModelAttribute a: Thing", "@$annotation\nclass Thing(var id: Long)")
      assertThat(rule.lint(code, compile = false)).describedAs(annotation).hasSize(1)
    }
  }

  @Test
  fun `reports a type matching the entity name pattern`() {
    assertThat(rule.lint(handler("@RequestBody a: UserEntity"), compile = false)).hasSize(1)
    assertThat(rule.lint(handler("@RequestBody a: List<UserEntity>"), compile = false)).isEmpty()
  }

  @Test
  fun `honours a configured pattern`() {
    val custom = MassAssignment(TestConfig("entityTypePattern" to ".*Model"))
    assertThat(custom.lint(handler("@RequestBody a: UserModel"), compile = false)).hasSize(1)
    assertThat(custom.lint(handler("@RequestBody a: UserEntity"), compile = false)).isEmpty()
  }

  @Test
  fun `ignores DTOs and non-bound parameters`() {
    val declarations = "@Entity\nclass User(var id: Long)"
    assertThat(rule.lint(handler("@RequestBody dto: UserDto", declarations), compile = false))
        .isEmpty()
    assertThat(rule.lint(handler("@PathVariable user: User", declarations), compile = false))
        .isEmpty()
  }

  @Test
  fun `ignores functions that are not request handlers`() {
    val code = "@Entity\nclass User\nfun create(@RequestBody user: User) = 1"
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
