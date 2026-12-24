package nl.makan1869.securityscanner.spring.authentication

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.chainNames
import nl.makan1869.securityscanner.psi.isConstantString
import nl.makan1869.securityscanner.psi.selectorName
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtFile
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

/**
 * Reports users with a password that is hardcoded in the source: `User` builders and constructor of
 * Spring Security, and `inMemoryAuthentication().withUser(...)`. Hardcoded credentials appear in
 * version control and in every deployed artifact. Load users from a database or an identity
 * provider. Alternatively, read the password from externalized configuration.
 *
 * Noncompliant:
 * ```kotlin
 * User.withUsername("admin").password("{noop}secret").roles("ADMIN").build()
 * InMemoryUserDetailsManager(User.builder().username("a").password("{bcrypt}...").build())
 * auth.inMemoryAuthentication().withUser("admin").password("secret")
 * ```
 *
 * Compliant:
 * ```kotlin
 * User.withUsername("admin").password(encoder.encode(properties.adminPassword)).build()
 * ```
 */
class HardcodedInMemoryUser(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A07,
        "Do not define users with hardcoded passwords.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val hardcoded =
        when (expression.calleeName) {
          "password" -> isUserBuilderPassword(expression)
          "User" -> isUserConstructorWithLiteral(expression)
          else -> false
        }
    if (hardcoded) {
      report(
          expression,
          "The code defines a user with a hardcoded password. " +
              "Read credentials from a user store or " +
              "externalized configuration.",
      )
    }
  }

  private fun isUserBuilderPassword(call: KtCallExpression): Boolean {
    val names = call.chainNames
    val isUserBuilder = names.any { it in USER_BUILDER_STARTS } || isUserBuilderChain(names)
    return isUserBuilder &&
        call.argumentExpressions.firstOrNull()?.isLiteralOrEncodedLiteral() == true
  }

  private fun isUserBuilderChain(names: List<String>): Boolean =
      "builder" in names && "User" in names

  private fun isUserConstructorWithLiteral(call: KtCallExpression): Boolean {
    if (call.valueArguments.size < MIN_USER_CONSTRUCTOR_ARGUMENTS) return false
    val isSpringUser =
        call.isInsideUserStore() || call.getParentOfType<KtFile>(strict = true).importsSpringUser()
    return isSpringUser && call.argument(1, "password")?.isConstantString() == true
  }

  private fun KtCallExpression.isInsideUserStore(): Boolean {
    var current = getParentOfType<KtCallExpression>(strict = true)
    while (current != null) {
      if (current.calleeName in USER_STORES) return true
      current = current.getParentOfType<KtCallExpression>(strict = true)
    }
    return false
  }

  private fun KtFile?.importsSpringUser(): Boolean =
      this?.importDirectives.orEmpty().any {
        val path = it.importPath?.pathStr
        path == SPRING_USER || path == "$SPRING_USER_PACKAGE.*"
      }

  private fun KtExpression.isLiteralOrEncodedLiteral(): Boolean =
      isConstantString() ||
          this is KtDotQualifiedExpression &&
              selectorName == "encode" &&
              (selectorExpression as? KtCallExpression)
                  ?.argumentExpressions
                  ?.singleOrNull()
                  ?.isConstantString() == true

  private companion object {
    val USER_BUILDER_STARTS = setOf("withUsername", "withDefaultPasswordEncoder", "withUser")
    val USER_STORES = setOf("InMemoryUserDetailsManager", "MapReactiveUserDetailsService")
    const val MIN_USER_CONSTRUCTOR_ARGUMENTS = 3
    const val SPRING_USER_PACKAGE = "org.springframework.security.core.userdetails"
    const val SPRING_USER = "$SPRING_USER_PACKAGE.User"
  }
}
