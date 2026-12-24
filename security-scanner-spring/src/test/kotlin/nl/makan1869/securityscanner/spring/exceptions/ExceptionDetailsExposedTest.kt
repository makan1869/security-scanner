package nl.makan1869.securityscanner.spring.exceptions

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class ExceptionDetailsExposedTest {

  private val rule = ExceptionDetailsExposed(Config.empty)

  private fun lintHandler(body: String) =
      rule.lint(
          """
          @RestControllerAdvice
          class Advice {
              @ExceptionHandler(Exception::class)
              fun handle(e: Exception): Any {
                  $body
              }
          }
          """
              .trimIndent(),
          compile = false,
      )

  private fun lintController(body: String) =
      rule.lint(
          """
          @RestController
          class C {
              @GetMapping("/x")
              fun get(): Any {
                  try {
                      service.run()
                  } catch (ex: IOException) {
                      $body
                  }
                  return "ok"
              }
          }
          """
              .trimIndent(),
          compile = false,
      )

  @Test
  fun `reports the message in a response body`() {
    val findings = lintHandler("return ResponseEntity.status(500).body(e.message)")
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A10:2025]")
  }

  @Test
  fun `reports the ResponseEntity constructor`() {
    assertThat(lintHandler("return ResponseEntity(e.localizedMessage, HttpStatus.BAD_REQUEST)"))
        .hasSize(1)
  }

  @Test
  fun `reports the exception itself in a body or as return value`() {
    assertThat(lintHandler("return ResponseEntity.badRequest().body(e)")).hasSize(1)
    assertThat(lintHandler("return e")).hasSize(1)
  }

  @Test
  fun `reports ResponseStatusException with the message`() {
    assertThat(lintController("throw ResponseStatusException(HttpStatus.BAD_REQUEST, ex.message)"))
        .hasSize(1)
  }

  @Test
  fun `reports ProblemDetail construction and assignment`() {
    val factory = "return ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, e.message)"
    assertThat(lintHandler(factory)).hasSize(1)
    val assignment = "val p = ProblemDetail.forStatus(400)\np.detail = e.message\nreturn p"
    assertThat(lintHandler(assignment)).hasSize(1)
  }

  @Test
  fun `reports a map with the message that is returned`() {
    assertThat(lintHandler("return mapOf(\"error\" to e.message)")).hasSize(1)
    val nested = """return ResponseEntity.ok(mapOf("error" to "x: ${'$'}{e.message}"))"""
    assertThat(lintHandler(nested)).hasSize(1)
  }

  @Test
  fun `reports string conversions of the exception`() {
    assertThat(lintHandler("return \"failed: ${'$'}e\"")).hasSize(1)
    assertThat(lintHandler("return e.toString()")).hasSize(1)
  }

  @Test
  fun `reports stack traces`() {
    assertThat(lintHandler("return e.stackTraceToString()")).hasSize(1)
    assertThat(lintHandler("return e.stackTrace")).hasSize(1)
    assertThat(lintHandler("val s = e.stackTraceToString()\nreturn s")).hasSize(1)
  }

  @Test
  fun `reports printStackTrace to a writer or stderr`() {
    assertThat(lintHandler("e.printStackTrace(response.writer)\nreturn 1")).hasSize(1)
    assertThat(lintController("ex.printStackTrace()")).hasSize(1)
  }

  @Test
  fun `reports writing the message to the response`() {
    assertThat(lintController("response.writer.write(ex.message)")).hasSize(1)
    assertThat(lintController("response.sendError(500, ex.message)")).hasSize(1)
  }

  @Test
  fun `reports an exception variable of a handler outside a catch`() {
    val code =
        """
        @ControllerAdvice
        class Advice {
            @ExceptionHandler
            fun handle(ex: IllegalStateException) = ResponseEntity.status(500).body(ex.message)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report generic responses with logging`() {
    val body =
        listOf(
                "log.error(\"Unhandled: ${'$'}{e.message}\", e)",
                "log.error(\"trace: ${'$'}{e.stackTraceToString()}\")",
                "return ResponseEntity.status(500).body(\"Internal server error\")",
            )
            .joinToString("\n")
    assertThat(lintHandler(body)).isEmpty()
  }

  @Test
  fun `does not report the exception as cause`() {
    assertThat(lintController("throw ResponseStatusException(HttpStatus.BAD_REQUEST, \"bad\", ex)"))
        .isEmpty()
  }

  @Test
  fun `does not report outside handlers`() {
    val code =
        """
        class Service {
            fun run(): String =
                try { work() } catch (e: Exception) { return e.message ?: "" }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report unrelated variables`() {
    assertThat(lintHandler("val other = Foo()\nreturn ResponseEntity.ok(other.message)")).isEmpty()
  }
}
