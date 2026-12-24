package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.isConstantString
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.referencesAny
import nl.makan1869.securityscanner.spring.userInputParameterNames
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression

/**
 * Reports `JpaSort.unsafe(...)` calls with a property argument that is not a constant string.
 * `JpaSort.unsafe` skips the check that sort properties are real entity properties, so user input
 * can inject SQL or JPQL into the ORDER BY clause. Use `Sort.by(...)` with an allow-list instead.
 *
 * Noncompliant:
 * ```kotlin
 * fun list(@RequestParam sort: String) = repository.findAll(JpaSort.unsafe(sort))
 * ```
 *
 * Compliant:
 * ```kotlin
 * fun list(@RequestParam sort: String): List<User> {
 *   val property = if (sort in ALLOWED) sort else "id"
 *   return repository.findAll(Sort.by(property))
 * }
 * ```
 */
class UnsafeJpaSort(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A05,
        "JpaSort.unsafe with a non-constant property allows injection into ORDER BY.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (expression.calleeName != "unsafe" || expression.receiverName != "JpaSort") return
    val dynamic =
        expression.argumentExpressions.filterNot { it.isConstantString() || it.isDirection() }
    if (dynamic.isEmpty()) return
    val userInput = expression.userInputParameterNames()
    val message =
        if (dynamic.any { it.referencesAny(userInput) }) {
          "The code calls JpaSort.unsafe with request input. " +
              "This allows SQL/JPQL injection into ORDER BY. " +
              "Use Sort.by with an allow-list of properties."
        } else {
          "JpaSort.unsafe skips property validation. " +
              "Make sure that the properties are constants. " +
              "Alternatively, use Sort.by with an allow-list."
        }
    report(expression, message)
  }

  private fun KtExpression.isDirection(): Boolean =
      text.startsWith("Sort.Direction.") || text.startsWith("Direction.")
}
