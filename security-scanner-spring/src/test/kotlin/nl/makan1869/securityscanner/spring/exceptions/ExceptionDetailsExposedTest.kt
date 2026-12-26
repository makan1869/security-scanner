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

  private fun lintCatch(caught: String, body: String) =
      rule.lint(
          """
          @RestController
          class C {
              @PostMapping("/x")
              fun create(): Any {
                  try {
                      service.run()
                  } catch (e: $caught) {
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
  fun `does not report the message of a specific exception with a client error status`() {
    val bodies =
        mapOf(
            "DuplicateNameException" to
                "throw ResponseStatusException(HttpStatus.BAD_REQUEST, e.message)",
            "IllegalArgumentException" to "throw ResponseStatusException(CONFLICT, e.message)",
            "IllegalStateException" to "throw ResponseStatusException(409, e.message)",
            "ImageConversionException" to
                "return ProblemDetail.forStatusAndDetail(HttpStatus.NOT_FOUND, e.message)",
        )
    bodies.forEach { (caught, body) -> assertThat(lintCatch(caught, body)).isEmpty() }
  }

  @Test
  fun `does not report a when branch that narrows to specific exceptions`() {
    val body =
        """
        when (e) {
            is DuplicateNameException,
            is PathContainedInPath,
            -> throw ResponseStatusException(HttpStatus.BAD_REQUEST, e.message)
            else -> throw ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR)
        }
        """
            .trimIndent()
    assertThat(lintCatch("Exception", body)).isEmpty()
  }

  @Test
  fun `reports a when branch that also matches a broad exception`() {
    val body =
        """
        when (e) {
            is FileNotFoundException,
            is DuplicateNameException,
            -> throw ResponseStatusException(HttpStatus.BAD_REQUEST, e.message)
            else -> throw ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR)
        }
        """
            .trimIndent()
    assertThat(lintCatch("Exception", body)).hasSize(1)
  }

  @Test
  fun `reports broad exceptions with a client error status`() {
    val caught =
        listOf(
            "Exception",
            "RuntimeException",
            "SQLException",
            "DataAccessException",
            "NoSuchFileException",
            "HttpClientErrorException",
            "JsonProcessingException",
        )
    caught.forEach {
      assertThat(lintCatch(it, "throw ResponseStatusException(HttpStatus.BAD_REQUEST, e.message)"))
          .hasSize(1)
    }
  }

  @Test
  fun `reports a specific exception with a server error status or in a body`() {
    assertThat(
            lintCatch(
                "DuplicateNameException",
                "throw ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, e.message)",
            ),
        )
        .hasSize(1)
    assertThat(lintCatch("DuplicateNameException", "throw ResponseStatusException(500, e.message)"))
        .hasSize(1)
    assertThat(
            lintCatch(
                "DuplicateNameException",
                "return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(e.toString())",
            ),
        )
        .hasSize(1)
  }

  @Test
  fun `reports a when branch with a negated is condition`() {
    val body =
        """
        when (e) {
            !is DuplicateNameException -> throw ResponseStatusException(HttpStatus.BAD_REQUEST, e.message)
            else -> throw ResponseStatusException(HttpStatus.CONFLICT)
        }
        """
            .trimIndent()
    assertThat(lintCatch("Exception", body)).hasSize(1)
  }

  @Test
  fun `reports data access, file and message exceptions with a client error status`() {
    val caught =
        listOf(
            "DataIntegrityViolationException",
            "DuplicateKeyException",
            "JpaSystemException",
            "OptimisticLockingFailureException",
            "BadSqlGrammarException",
            "HttpMessageNotReadableException",
            "MethodArgumentTypeMismatchException",
            "FileAlreadyExistsException",
            "DirectoryNotEmptyException",
            "AccessDeniedException",
            "ConstraintViolationException",
            "UnknownHostException",
            "StackOverflowError",
        )
    caught.forEach {
      assertThat(lintCatch(it, "throw ResponseStatusException(HttpStatus.CONFLICT, e.message)"))
          .describedAs(it)
          .hasSize(1)
    }
  }

  @Test
  fun `does not report validation and access exceptions that the file imports`() {
    val code =
        """
        import jakarta.validation.ConstraintViolationException
        import org.springframework.security.access.AccessDeniedException

        @RestController
        class C {
            @PostMapping("/x")
            fun create(): Any {
                try {
                    service.run()
                } catch (e: ConstraintViolationException) {
                    throw ResponseStatusException(HttpStatus.BAD_REQUEST, e.message)
                } catch (e: AccessDeniedException) {
                    throw ResponseStatusException(HttpStatus.FORBIDDEN, e.localizedMessage)
                }
                return "ok"
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports the exception itself or its string with a client error status`() {
    val bodies =
        listOf(
            "throw ResponseStatusException(HttpStatus.BAD_REQUEST, \"${'$'}e\")",
            "throw ResponseStatusException(HttpStatus.BAD_REQUEST, \"Failed: ${'$'}{e}\")",
            "throw ResponseStatusException(HttpStatus.BAD_REQUEST, e.toString())",
        )
    bodies.forEach {
      assertThat(lintCatch("DuplicateNameException", it)).describedAs(it).hasSize(1)
    }
  }

  @Test
  fun `reports deserialization, persistence and connection exceptions with a client error status`() {
    val caught =
        listOf(
            "MismatchedInputException",
            "InvalidFormatException",
            "MissingKotlinParameterException",
            "EntityNotFoundException",
            "ResourceAccessException",
            "ConnectException",
        )
    caught.forEach {
      assertThat(lintCatch(it, "throw ResponseStatusException(HttpStatus.BAD_REQUEST, e.message)"))
          .describedAs(it)
          .hasSize(1)
    }
  }
}
