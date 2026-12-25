package nl.makan1869.securityscanner.spring.exceptions

import com.intellij.psi.PsiElement
import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.DEFAULT_LOGGER_NAMES
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.hasAnnotation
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
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtQualifiedExpression
import org.jetbrains.kotlin.psi.KtReturnExpression
import org.jetbrains.kotlin.psi.KtStringTemplateEntryWithExpression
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
      sink.exposures(variables).filter(reported::add).forEach { report(it, EXPOSED_MESSAGE) }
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
                Sink(it, call.calleeName != "ResponseStatusException")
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
        setOf("message", "localizedMessage", "stackTrace", "stackTraceToString", "toString")
    val STACK_TRACE_SELECTORS = setOf("stackTrace", "stackTraceToString")
    val RESPONSE_CALLS =
        setOf(
            "body",
            "ResponseEntity",
            "ResponseStatusException",
            "forStatusAndDetail",
            "sendError",
        )
    val WRITER_CALLS = setOf("write", "print", "println", "append")
    val WRITER_RECEIVER = Regex("(?i)(writer|response|outputstream)")
    val DETAIL_TARGETS = setOf("detail", "body", "message", "error", "errorMessage", "reason")
  }
}
