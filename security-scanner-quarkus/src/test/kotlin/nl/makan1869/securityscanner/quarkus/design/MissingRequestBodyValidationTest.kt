package nl.makan1869.securityscanner.quarkus.design

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class MissingRequestBodyValidationTest {

  private val rule = MissingRequestBodyValidation(Config.empty)

  private fun lint(parameters: String, annotation: String = "@POST") =
      rule.lint(
          """
          class C {
              $annotation
              fun create($parameters) = service.create()
          }
          """
              .trimIndent(),
          compile = false,
      )

  @Test
  fun `reports an unvalidated request body`() {
    val findings = lint("user: UserDto")
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A06:2025]")
  }

  @Test
  fun `reports an unvalidated body next to other parameters`() {
    assertThat(lint("@PathParam(\"id\") id: Long, user: UserDto, @Context info: UriInfo"))
        .hasSize(1)
    assertThat(lint("user: UserDto", annotation = "@PUT")).hasSize(1)
    assertThat(lint("user: UserDto?", annotation = "@PATCH")).hasSize(1)
  }

  @Test
  fun `reports an unvalidated BeanParam`() {
    val findings = lint("@BeanParam filter: Filter")
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).contains("@BeanParam")
  }

  @Test
  fun `does not report validated parameters`() {
    assertThat(lint("@Valid user: UserDto")).isEmpty()
    assertThat(lint("@field:Valid user: UserDto")).isEmpty()
    assertThat(lint("@param:Valid user: UserDto")).isEmpty()
    assertThat(lint("@Valid @BeanParam filter: Filter")).isEmpty()
  }

  @Test
  fun `does not report simple and stream types`() {
    listOf(
            "text: String",
            "n: Int",
            "ids: List<Long>",
            "m: Map<String, String>",
            "b: ByteArray",
            "s: InputStream",
            "o: JsonObject",
            "a: JsonArray",
            "b: Buffer",
            "f: FileUpload",
            "m: Multi<String>",
            "u: Uni<Foo>",
        )
        .forEach { assertThat(lint(it)).describedAs(it).isEmpty() }
  }

  @Test
  fun `does not report methods that are not request handlers`() {
    val code =
        """
        class C {
            fun create(user: UserDto) = 1
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report Spring style code`() {
    val code =
        """
        class C {
            @PostMapping("/users")
            fun create(@RequestBody user: UserDto) = 1
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
