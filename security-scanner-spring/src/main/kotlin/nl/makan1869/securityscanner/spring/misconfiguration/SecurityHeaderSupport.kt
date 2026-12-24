package nl.makan1869.securityscanner.spring.misconfiguration

import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.enclosingLambdaCall
import nl.makan1869.securityscanner.psi.resolveLocalValue
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtConstantExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getQualifiedExpressionForSelector

// Helpers of the WeakSecurityHeaderValue rule.

private val SCRIPT_WEAK_SOURCES = setOf("'unsafe-inline'", "'unsafe-eval'", "*", "data:", "http:")
private val INLINE_NEUTRALIZERS = listOf("'nonce-", "'sha256-", "'sha384-", "'sha512-")
private const val STRICT_DYNAMIC = "'strict-dynamic'"
private const val UNSAFE_INLINE = "'unsafe-inline'"

/** Describes the weakness of a Content-Security-Policy string, or returns `null`. */
internal fun cspProblem(policy: String): String? {
  val directives =
      policy
          .split(';')
          .map { it.trim().split(Regex("\\s+")) }
          .filter { it.first().isNotEmpty() }
          .associate { it.first().lowercase() to it.drop(1) }
  val scriptSources = directives["script-src"] ?: directives["default-src"].orEmpty()
  val neutralized =
      STRICT_DYNAMIC in scriptSources ||
          scriptSources.any { source -> INLINE_NEUTRALIZERS.any { source.startsWith(it) } }
  val weak = scriptSources.filter {
    it.lowercase() in SCRIPT_WEAK_SOURCES && !(neutralized && it == UNSAFE_INLINE)
  }
  return when {
    weak.isNotEmpty() -> "allows weak script sources (${weak.joinToString(" ")})"
    "*" in directives["object-src"].orEmpty() -> "allows any source for object-src"
    else -> null
  }
}

/** The value of an integer literal (also through one local `val`), or `null`. */
internal fun KtExpression.literalNumber(): Long? =
    (resolveLocalValue() as? KtConstantExpression)
        ?.text
        ?.replace("_", "")
        ?.trimEnd('L', 'l')
        ?.toLongOrNull()

// Names of the calls in the qualified chain and of all calls whose lambda contains this one.
internal fun KtExpression.contextNames(): Set<String> {
  var top: KtExpression = this
  while (true) {
    top = top.getQualifiedExpressionForSelector() ?: break
  }
  val names =
      top.collectDescendantsOfType<KtCallExpression>().mapNotNullTo(mutableSetOf()) {
        it.calleeName
      }
  var lambdaCall = enclosingLambdaCall
  while (lambdaCall != null) {
    lambdaCall.calleeName?.let { names += it }
    lambdaCall = lambdaCall.enclosingLambdaCall
  }
  return names
}
