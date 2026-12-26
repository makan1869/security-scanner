package nl.makan1869.securityscanner.spring.exceptions

import com.intellij.psi.PsiElement
import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.DEFAULT_LOGGER_NAMES
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.hasAnnotation
import nl.makan1869.securityscanner.psi.importsAny
import nl.makan1869.securityscanner.psi.isAccessOn
import nl.makan1869.securityscanner.psi.isCallOn
import nl.makan1869.securityscanner.psi.isLoggerCall
import nl.makan1869.securityscanner.psi.receiverExpression
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.psi.simpleTypeName
import nl.makan1869.securityscanner.spring.REQUEST_MAPPING_ANNOTATIONS
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtCatchClause
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtConstantExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtQualifiedExpression
import org.jetbrains.kotlin.psi.KtReturnExpression
import org.jetbrains.kotlin.psi.KtStringTemplateEntryWithExpression
import org.jetbrains.kotlin.psi.KtWhenConditionIsPattern
import org.jetbrains.kotlin.psi.KtWhenEntry
import org.jetbrains.kotlin.psi.KtWhenExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType
import org.jetbrains.kotlin.psi.psiUtil.parents

/**
 * Reports exception internals that the code sends to clients. Examples are the message, stack trace
 * or `toString()` of an exception (or the exception itself). The rule reports them in these places:
 * - A response body.
 * - A `ResponseStatusException` or a `ProblemDetail`.
 * - The return value of a handler.
 * - A response writer.
 *
 * The rule applies to `@ExceptionHandler` functions, `@ControllerAdvice` / `@RestControllerAdvice`
 * classes and request handlers. Messages and stack traces reveal class names, queries and file
 * paths that help an attacker. Send a generic message. Log the details instead.
 *
 * The rule does not report the message of a specific caught exception in a
 * `ResponseStatusException` or a `ProblemDetail` with a 4xx status. Applications use this pattern
 * to send validation errors, for example from `require(..)` or from their own exception classes.
 * Only `message` and `localizedMessage` are exempt. The exception itself and `toString()` show
 * class names, so the rule reports them.
 *
 * The rule still reports the message of an exception that can contain internal data. Examples are
 * broad types (`Exception`, `RuntimeException`), I/O and file exceptions, JDBC, JPA and Spring data
 * access exceptions, and JSON, XML and HTTP message exceptions. A `when` entry with an `!is`
 * condition is not specific.
 *
 * Noncompliant:
 * ```kotlin
 * @ExceptionHandler(Exception::class)
 * fun handle(e: Exception) = ResponseEntity.status(500).body(e.message)
 *
 * @GetMapping("/x")
 * fun get(): String =
 *   try { service.run() } catch (e: Exception) { return e.stackTraceToString() }
 * ```
 *
 * Compliant:
 * ```kotlin
 * @ExceptionHandler(Exception::class)
 * fun handle(e: Exception): ResponseEntity<String> {
 *   log.error("Unhandled exception", e)
 *   return ResponseEntity.status(500).body("Internal server error")
 * }
 *
 * @PostMapping("/libraries")
 * fun create(@RequestBody library: LibraryDto) =
 *   try { service.create(library) } catch (e: DuplicateNameException) {
 *     throw ResponseStatusException(HttpStatus.BAD_REQUEST, e.message)
 *   }
 * ```
 */
class ExceptionDetailsExposed(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A10,
        "Do not expose exception details to clients.",
    ) {

  @Configuration("regular expression matching the names of logger variables")
  private val loggerNames: Regex by config(DEFAULT_LOGGER_NAMES) { Regex(it) }

  override fun visitNamedFunction(function: KtNamedFunction) {
    super.visitNamedFunction(function)
    val nested = function.getParentOfType<KtNamedFunction>(strict = true) != null
    val variables =
        if (nested || !function.isHandlerScope()) emptySet() else function.exceptionVariables()
    if (variables.isEmpty()) return
    val reported = mutableSetOf<PsiElement>()
    function.exposureSinks().forEach { sink ->
      sink
          .exposures(variables)
          .filterNot { it.isInClientErrorDetail() && it.isSpecificCaughtException() }
          .filter(reported::add)
          .forEach { report(it, EXPOSED_MESSAGE) }
    }
    function.stackTraceUses(variables).filter(reported::add).forEach {
      report(it, STACK_TRACE_MESSAGE)
    }
  }

  private fun KtNamedFunction.isHandlerScope(): Boolean {
    val advice = getParentOfType<KtClassOrObject>(strict = true)
    return hasAnnotation(EXCEPTION_HANDLER, *REQUEST_MAPPING_ANNOTATIONS.toTypedArray()) ||
        advice?.hasAnnotation("ControllerAdvice", "RestControllerAdvice") == true
  }

  // Catch parameters and, for `@ExceptionHandler`, the parameters of exception type.
  private fun KtNamedFunction.exceptionVariables(): Set<String> {
    val caught =
        collectDescendantsOfType<KtCatchClause>().mapNotNull { it.catchParameter?.name }.toSet()
    if (!hasAnnotation(EXCEPTION_HANDLER)) return caught
    val parameters =
        valueParameters
            .filter { parameter ->
              val type = parameter.typeReference?.text?.simpleTypeName().orEmpty()
              EXCEPTION_SUFFIXES.any { type.endsWith(it) }
            }
            .mapNotNull { it.name }
    return caught + parameters
  }

  // Expressions whose value reaches the client, paired with whether a bare exception counts.
  private fun KtNamedFunction.exposureSinks(): List<Sink> {
    val returned =
        collectDescendantsOfType<KtReturnExpression>().mapNotNull { it.returnedExpression } +
            listOfNotNull(bodyExpression.takeUnless { hasBlockBody() })
    val fromCalls =
        collectDescendantsOfType<KtCallExpression>()
            .filter { it.isResponseSink() }
            .flatMap { call ->
              call.argumentExpressions.map {
                Sink(it, call.calleeName != RESPONSE_STATUS_EXCEPTION)
              }
            }
    val assigned =
        collectDescendantsOfType<KtBinaryExpression> {
              it.operationToken == KtTokens.EQ && it.left.assignedName() in DETAIL_TARGETS
            }
            .mapNotNull { it.right }
    return (returned + assigned).map { Sink(it, bareCounts = true) } + fromCalls
  }

  private fun KtExpression?.assignedName(): String? =
      when (this) {
        is KtNameReferenceExpression -> getReferencedName()
        is KtQualifiedExpression -> selectorName
        else -> null
      }

  private fun KtCallExpression.isResponseSink(): Boolean {
    val receiver = (parent as? KtQualifiedExpression)?.receiverExpression?.text.orEmpty()
    return calleeName in RESPONSE_CALLS ||
        calleeName in WRITER_CALLS && WRITER_RECEIVER.containsMatchIn(receiver)
  }

  private fun Sink.exposures(variables: Set<String>): List<KtExpression> =
      (listOf(expression) + expression.collectDescendantsOfType<KtExpression>()).filter {
        it.isAccessOn(variables, EXPOSING_SELECTORS) ||
            it is KtNameReferenceExpression &&
                it.getReferencedName() in variables &&
                (bareCounts && it === expression ||
                    it.parent is KtStringTemplateEntryWithExpression)
      }

  // Stack traces are always sensitive. Only a log call may contain them.
  private fun KtNamedFunction.stackTraceUses(variables: Set<String>): List<KtExpression> =
      collectDescendantsOfType<KtExpression> {
        (it.isAccessOn(variables, STACK_TRACE_SELECTORS) ||
            it is KtCallExpression && it.isPrintStackTrace(variables)) && !it.isInsideLogCall()
      }

  private fun KtCallExpression.isPrintStackTrace(variables: Set<String>): Boolean =
      isCallOn(variables, "printStackTrace")

  private fun KtExpression.isInsideLogCall(): Boolean = parents.any {
    it is KtCallExpression && it.isLoggerCall(loggerNames)
  }

  private class Sink(val expression: KtExpression, val bareCounts: Boolean)

  private companion object {
    const val EXCEPTION_HANDLER = "ExceptionHandler"
    const val EXPOSED_MESSAGE =
        "The code sends exception details to the client. Return a generic message. Log the " +
            "exception on the server instead."
    const val STACK_TRACE_MESSAGE =
        "The code exposes the stack trace. Log the exception with a logger instead of printing it."
    val EXCEPTION_SUFFIXES = listOf("Exception", "Throwable", "Error")
    val EXPOSING_SELECTORS =
        MESSAGE_SELECTORS + setOf("stackTrace", "stackTraceToString", "toString")
    val STACK_TRACE_SELECTORS = setOf("stackTrace", "stackTraceToString")
    val RESPONSE_CALLS =
        setOf(
            "body",
            "ResponseEntity",
            RESPONSE_STATUS_EXCEPTION,
            "forStatusAndDetail",
            "sendError",
        )
    val WRITER_CALLS = setOf("write", "print", "println", "append")
    val WRITER_RECEIVER = Regex("(?i)(writer|response|outputstream)")
    val DETAIL_TARGETS = setOf("detail", "body", "message", "error", "errorMessage", "reason")
  }
}

private const val RESPONSE_STATUS_EXCEPTION = "ResponseStatusException"
private val STATUS_DETAIL_CALLS = setOf(RESPONSE_STATUS_EXCEPTION, "forStatusAndDetail")
private val CLIENT_ERROR_CODES = 400..499
private val CLIENT_ERROR_STATUSES =
    setOf(
        "BAD_REQUEST",
        "UNAUTHORIZED",
        "FORBIDDEN",
        "NOT_FOUND",
        "METHOD_NOT_ALLOWED",
        "NOT_ACCEPTABLE",
        "CONFLICT",
        "GONE",
        "PRECONDITION_FAILED",
        "PAYLOAD_TOO_LARGE",
        "CONTENT_TOO_LARGE",
        "UNSUPPORTED_MEDIA_TYPE",
        "UNPROCESSABLE_ENTITY",
        "UNPROCESSABLE_CONTENT",
        "TOO_MANY_REQUESTS",
    )

// Exceptions with messages that can contain file paths, queries, class names or the body of a
// remote response. A type is broad if its name is in BROAD_EXCEPTIONS, ends with one of
// BROAD_EXCEPTION_SUFFIXES or contains one of BROAD_EXCEPTION_PARTS.
private val BROAD_EXCEPTIONS =
    setOf(
        "Exception",
        "Throwable",
        "RuntimeException",
        "NullPointerException",
        "ClassCastException",
        "UnsupportedOperationException",
        "ArithmeticException",
        "ConcurrentModificationException",
        "NoSuchElementException",
        "ClassNotFoundException",
        "NoSuchMethodException",
        "NoSuchFieldException",
        "IllegalAccessException",
        "InvocationTargetException",
        "ReflectiveOperationException",
        "FileAlreadyExistsException",
        "DirectoryNotEmptyException",
        "NotDirectoryException",
        "InvalidPathException",
        "FileSystemLoopException",
        "AtomicMoveNotSupportedException",
        "MalformedURLException",
        "URISyntaxException",
        "UnknownHostException",
        "ConnectException",
        "InvalidClassException",
        "ResourceAccessException",
        "EntityNotFoundException",
        "LazyInitializationException",
        "MismatchedInputException",
        "InvalidFormatException",
        "UnrecognizedPropertyException",
        "InvalidDefinitionException",
        "MissingKotlinParameterException",
        "RestClientException",
        "WebClientException",
        "OptimisticLockingFailureException",
        "PessimisticLockingFailureException",
        "CannotAcquireLockException",
        "QueryTimeoutException",
        "TransactionSystemException",
        "UnexpectedRollbackException",
        "ConversionFailedException",
        "ConversionNotSupportedException",
        "SAXException",
        "ParserConfigurationException",
        "TransformerException",
        "XMLStreamException",
    )
private val BROAD_EXCEPTION_SUFFIXES =
    listOf(
        "Error",
        "IOException",
        "FileNotFoundException",
        "FileSystemException",
        "NoSuchFileException",
        "EOFException",
        "ZipException",
        "SocketException",
        "SocketTimeoutException",
        "SSLException",
        "IndexOutOfBoundsException",
        "TypeMismatchException",
        "ClientErrorException",
        "ServerErrorException",
        "ResponseException",
        "StatusCodeException",
    )
private val BROAD_EXCEPTION_PARTS =
    listOf(
        "Sql",
        "SQL",
        "Jdbc",
        "JDBC",
        "Jpa",
        "Hibernate",
        "Persistence",
        "DataAccess",
        "DataIntegrity",
        "DuplicateKey",
        "Json",
        "Jackson",
        "HttpMessage",
    )

// Names that belong to a broad and to a specific exception. The type is specific only if the file
// imports it from one of these classes.
private val AMBIGUOUS_EXCEPTIONS =
    mapOf(
        "ConstraintViolationException" to
            listOf(
                "jakarta.validation.ConstraintViolationException",
                "javax.validation.ConstraintViolationException",
            ),
        "AccessDeniedException" to
            listOf("org.springframework.security.access.AccessDeniedException"),
    )
private val MESSAGE_SELECTORS = setOf("message", "localizedMessage")

// The expression is an argument of a ResponseStatusException or ProblemDetail with a 4xx
// status, for example HttpStatus.CONFLICT.
private fun KtExpression.isInClientErrorDetail(): Boolean =
    parents.filterIsInstance<KtCallExpression>().firstOrNull()?.hasClientErrorStatus() == true

private fun KtCallExpression.hasClientErrorStatus(): Boolean {
  val status = argument(0)?.takeIf { calleeName in STATUS_DETAIL_CALLS } ?: return false
  val code = (status as? KtConstantExpression)?.text?.toIntOrNull()
  return code in CLIENT_ERROR_CODES || status.text.substringAfterLast('.') in CLIENT_ERROR_STATUSES
}

// The expression is `e.message` or `e.localizedMessage` of a catch parameter `e`, and the caught
// types are all specific. In `catch (e: Exception) { when (e) { is A, is B -> ... } }`, the caught
// types are A and B.
private fun KtExpression.isSpecificCaughtException(): Boolean {
  val access = this as? KtQualifiedExpression
  val variable = (access?.receiverExpression as? KtNameReferenceExpression)?.getReferencedName()
  if (variable == null || access.selectorName !in MESSAGE_SELECTORS) return false
  val catchType =
      parents
          .filterIsInstance<KtCatchClause>()
          .firstOrNull { it.catchParameter?.name == variable }
          ?.catchParameter
          ?.typeReference
          ?.text
          ?.simpleTypeName()
  val types = whenTypes(variable).takeIf { catchType != null } ?: listOfNotNull(catchType)
  return types.isNotEmpty() && types.none { isBroadException(it) }
}

// The types of the `is` conditions of the enclosing `when (variable)` entry, or `null`. An entry
// with an `!is` condition also matches other types, so it gives `null`.
private fun KtExpression.whenTypes(variable: String): List<String>? =
    parents
        .filterIsInstance<KtWhenEntry>()
        .firstOrNull { (it.parent as? KtWhenExpression)?.subjectExpression?.text == variable }
        ?.takeIf { entry ->
          !entry.isElse && entry.conditions.all { it is KtWhenConditionIsPattern && !it.isNegated }
        }
        ?.conditions
        ?.mapNotNull { (it as KtWhenConditionIsPattern).typeReference?.text?.simpleTypeName() }

private fun KtExpression.isBroadException(type: String): Boolean {
  val specificImports = AMBIGUOUS_EXCEPTIONS[type]
  return if (specificImports != null) {
    !importsAny(*specificImports.toTypedArray())
  } else {
    type in BROAD_EXCEPTIONS ||
        BROAD_EXCEPTION_SUFFIXES.any { type.endsWith(it) } ||
        BROAD_EXCEPTION_PARTS.any { it in type }
  }
}
