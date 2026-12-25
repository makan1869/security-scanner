package nl.makan1869.securityscanner.spring.misconfiguration

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.isBooleanLiteral
import org.jetbrains.kotlin.psi.KtAnnotationEntry

/**
 * Reports `@EnableWebSecurity(debug = true)`. Debug mode logs request details such as headers,
 * cookies and the security filter chain. This leaks sensitive data. Never turn it on in production.
 *
 * Noncompliant:
 * ```kotlin
 * @EnableWebSecurity(debug = true)
 * class SecurityConfig
 * ```
 *
 * Compliant:
 * ```kotlin
 * @EnableWebSecurity
 * class SecurityConfig
 * ```
 */
class SpringSecurityDebugEnabled(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A02,
        "Do not turn on the debug mode of Spring Security.",
    ) {

  override fun visitAnnotationEntry(annotationEntry: KtAnnotationEntry) {
    super.visitAnnotationEntry(annotationEntry)
    if (
        annotationEntry.shortName?.asString() == "EnableWebSecurity" &&
            annotationEntry.argument("debug")?.isBooleanLiteral(true) == true
    ) {
      report(
          annotationEntry,
          "@EnableWebSecurity(debug = true) logs sensitive request data. " +
              "Use 'debug = true' only for local troubleshooting.",
      )
    }
  }
}
