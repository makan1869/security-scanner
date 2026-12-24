package nl.makan1869.securityscanner.quarkus.exceptions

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
import nl.makan1869.securityscanner.psi.simpleTypeName
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtCatchClause
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtReturnExpression
import org.jetbrains.kotlin.psi.KtStringTemplateEntryWithExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType
import org.jetbrains.kotlin.psi.psiUtil.parents

/**
 * Reports exception internals that the code sends to clients from an `ExceptionMapper<T>`
 * implementation (`toResponse`) or a `@ServerExceptionMapper` function. Examples are the message,
 * stack trace or `toString()` of an exception (or the exception itself). The rule reports them in a
 * response entity, a response status reason or the return value. The rule also reports
 * `printStackTrace()`. Messages and stack traces reveal class names, queries and file paths that
 * help an attacker. Send a generic message. Log the details instead.
 *
 * Noncompliant:
 * ```kotlin
 * class Mapper : ExceptionMapper<Exception> {
 *   override fun toResponse(exception: Exception): Response =
 *     Response.status(500).entity(exception.message).build()
 * }
 *
 * @ServerExceptionMapper
 * fun map(e: IllegalStateException) = RestResponse.status(Status.BAD_REQUEST, e.message)
 * ```
 *
 * Compliant:
 * ```kotlin
 * @ServerExceptionMapper
 * fun map(e: IllegalStateException): RestResponse<String> {
 *   log.error("Unhandled exception", e)
 *   return RestResponse.status(Status.INTERNAL_SERVER_ERROR, "Internal server error")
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
    val variables = if (nested) emptySet() else function.exceptionVariables()
    if (variables.isEmpty()) return
    val reported = mutableSetOf<PsiElement>()
    function.exposureSinks().forEach { sink ->
      sink.exposures(variables).filter(reported::add).forEach { report(it, EXPOSED_MESSAGE) }
    }
    function.stackTraceUses(variables).filter(reported::add).forEach {
      report(it, STACK_TRACE_MESSAGE)
    }
  }

  // The exception parameters of a mapper function plus the catch parameters inside it.
  private fun KtNamedFunction.exceptionVariables(): Set<String> {
    val isServerMapper = hasAnnotation("ServerExceptionMapper")
    val isToResponse = name == "toResponse" && containingMapperClass()
    if (!isServerMapper && !isToResponse) return emptySet()
    val caught =
        collectDescendantsOfType<KtCatchClause>().mapNotNull { it.catchParameter?.name }.toSet()
    val parameters =
        valueParameters
            .filter { parameter ->
              val type = parameter.typeReference?.text?.simpleTypeName().orEmpty()
              isToResponse || EXCEPTION_SUFFIXES.any { type.endsWith(it) }
            }
            .mapNotNull { it.name }
    return caught + parameters
  }

  private fun KtNamedFunction.containingMapperClass(): Boolean =
      getParentOfType<KtClassOrObject>(strict = true)?.superTypeListEntries?.any {
        it.typeReference?.text?.simpleTypeName() == "ExceptionMapper"
      } == true

  // Expressions whose value reaches the client.
  private fun KtNamedFunction.exposureSinks(): List<Sink> {
    val returned =
        collectDescendantsOfType<KtReturnExpression>().mapNotNull { it.returnedExpression } +
            listOfNotNull(bodyExpression.takeUnless { hasBlockBody() })
    val fromCalls =
        collectDescendantsOfType<KtCallExpression> { it.calleeName in RESPONSE_CALLS }
            .flatMap { call -> call.argumentExpressions.map { Sink(it, bareCounts = true) } }
    return returned.map { Sink(it, bareCounts = true) } + fromCalls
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
            it is KtCallExpression && it.isCallOn(variables, "printStackTrace")) &&
            !it.isInsideLogCall()
      }

  private fun KtExpression.isInsideLogCall(): Boolean = parents.any {
    it is KtCallExpression && it.isLoggerCall(loggerNames)
  }

  private class Sink(val expression: KtExpression, val bareCounts: Boolean)

  private companion object {
    const val EXPOSED_MESSAGE =
        "The code sends exception details to the client. Return a generic message. Log the " +
            "exception on the server instead."
    const val STACK_TRACE_MESSAGE =
        "The code exposes the stack trace. Log the exception with a logger instead of printing it."
    val EXCEPTION_SUFFIXES = listOf("Exception", "Throwable", "Error")
    val EXPOSING_SELECTORS =
        setOf("message", "localizedMessage", "stackTrace", "stackTraceToString", "toString")
    val STACK_TRACE_SELECTORS = setOf("stackTrace", "stackTraceToString")
    val RESPONSE_CALLS = setOf("entity", "status", "ok", "create", "serverError", "created")
  }
}
