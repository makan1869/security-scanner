package nl.makan1869.securityscanner.quarkus.exceptions

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class ExceptionDetailsExposedTest {

  private val rule = ExceptionDetailsExposed(Config.empty)

  private fun lintMapper(body: String) =
      rule.lint(
          """
          class Mapper : ExceptionMapper<Exception> {
              override fun toResponse(exception: Exception): Response {
                  $body
              }
          }
          """
              .trimIndent(),
          compile = false,
      )

  private fun lintServerMapper(body: String) =
      rule.lint(
          """
          class Mappers {
              @ServerExceptionMapper
              fun map(e: IllegalStateException): Response {
                  $body
              }
          }
          """
              .trimIndent(),
          compile = false,
      )

  @Test
  fun `reports the message in a Response entity`() {
    val findings = lintMapper("return Response.status(500).entity(exception.message).build()")
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A10:2025]")
  }

  @Test
  fun `reports other exception internals`() {
    assertThat(
            lintMapper("return Response.serverError().entity(exception.localizedMessage).build()"),
        )
        .hasSize(1)
    assertThat(lintMapper("return Response.ok(exception.stackTraceToString()).build()")).hasSize(1)
    assertThat(lintMapper("return Response.ok(exception.toString()).build()")).hasSize(1)
    assertThat(lintMapper("return Response.ok().entity(exception).build()")).hasSize(1)
    assertThat(lintMapper("""return Response.ok("Error: ${'$'}{exception.message}").build()"""))
        .hasSize(1)
    assertThat(lintMapper("return Response.ok().entity(exception.stackTrace).build()")).hasSize(1)
  }

  @Test
  fun `reports printStackTrace`() {
    val findings = lintMapper("exception.printStackTrace()\nreturn Response.serverError().build()")
    assertThat(findings).hasSize(1)
  }

  @Test
  fun `reports server exception mappers`() {
    assertThat(lintServerMapper("return Response.status(400).entity(e.message).build()")).hasSize(1)
    assertThat(lintServerMapper("return RestResponse.status(Status.BAD_REQUEST, e.message)"))
        .hasSize(1)
    assertThat(
            lintServerMapper(
                "return RestResponse.ResponseBuilder.create(Status.BAD_REQUEST).entity(e.message).build()",
            ),
        )
        .hasSize(1)
    assertThat(lintServerMapper("return e.message")).hasSize(1)
  }

  @Test
  fun `reports expression bodies`() {
    val code =
        """
        class Mappers {
            @ServerExceptionMapper
            fun map(e: IllegalStateException) = RestResponse.status(Status.BAD_REQUEST, e.message)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report generic messages and logging`() {
    assertThat(
            lintServerMapper(
                """
                log.error("failed", e)
                log.error(e.stackTraceToString())
                return Response.status(500).entity("Internal server error").build()
                """
                    .trimIndent(),
            ),
        )
        .isEmpty()
    assertThat(lintMapper("log.warn(exception.message)\nreturn Response.serverError().build()"))
        .isEmpty()
    assertThat(
            lintMapper(
                "return Response.status(500).entity(exception.javaClass.simpleName).build()",
            ),
        )
        .isEmpty()
  }

  @Test
  fun `does not report outside exception mappers`() {
    val code =
        """
        class Resource {
            @GET
            fun get(): Response {
                try { service.run() } catch (e: Exception) { return Response.ok(e.message).build() }
                return Response.ok().build()
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report Spring style code`() {
    val code =
        """
        class Advice {
            @ExceptionHandler(Exception::class)
            fun handle(e: Exception) = ResponseEntity.status(500).body(e.message)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
