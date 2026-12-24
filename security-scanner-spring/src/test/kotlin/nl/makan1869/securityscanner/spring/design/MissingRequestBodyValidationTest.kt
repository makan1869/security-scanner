package nl.makan1869.securityscanner.spring.design

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class MissingRequestBodyValidationTest {

  private val rule = MissingRequestBodyValidation(Config.empty)

  private fun handler(parameter: String, classAnnotation: String = ""): String =
      """
      $classAnnotation
      class UserController {
          @PostMapping("/users")
          fun create($parameter) = service.create()
      }
      """
          .trimIndent()

  @Test
  fun `reports an unvalidated request body`() {
    val findings = rule.lint(handler("@RequestBody user: UserDto"), compile = false)
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A06:2025]").contains("'user'")
  }

  @Test
  fun `reports an unvalidated model attribute`() {
    assertThat(rule.lint(handler("@ModelAttribute form: SignupForm"), compile = false)).hasSize(1)
  }

  @Test
  fun `reports a nullable and generic body type`() {
    val code = handler("@RequestBody a: Mono<UserDto>, @RequestBody b: UserDto?")
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports other mapping annotations`() {
    val code =
        """
        class C {
            @RequestMapping("/x", method = [RequestMethod.PUT])
            fun update(@RequestBody dto: Dto) {}
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report valid or validated parameters`() {
    val code =
        handler(
            "@Valid @RequestBody a: UserDto, @Validated @RequestBody b: UserDto, " +
                "@RequestBody @field:Valid c: UserDto, @param:Valid @ModelAttribute d: UserDto",
        )
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report handlers in a validated class`() {
    val code = handler("@RequestBody user: UserDto", classAnnotation = "@Validated")
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report types that bean validation does not apply to`() {
    val code =
        handler(
            "@RequestBody a: String, @RequestBody b: Map<String, Any>, " +
                "@RequestBody c: List<UserDto>, @RequestBody d: ByteArray, " +
                "@RequestBody e: JsonNode, @RequestBody f: Resource, @RequestBody g: Long?",
        )
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report functions that are not request handlers`() {
    val code =
        """
        class C {
            fun create(@RequestBody user: UserDto) {}
            @PostMapping fun other(@RequestParam name: UserDto, user: UserDto) {}
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
