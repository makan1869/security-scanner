package nl.makan1869.securityscanner.spring.misconfiguration

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.isBooleanLiteral
import org.jetbrains.kotlin.psi.KtAnnotationEntry

/**
 * Reports `@EnableWebSecurity(debug = true)`. Debug mode logs request details such as headers,
 * cookies and the security filter chain, which leaks sensitive data; it must never be enabled in
 * production.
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
        "Spring Security debug mode should not be enabled.",
    ) {

  override fun visitAnnotationEntry(annotationEntry: KtAnnotationEntry) {
    super.visitAnnotationEntry(annotationEntry)
    if (
        annotationEntry.shortName?.asString() == "EnableWebSecurity" &&
            annotationEntry.argument("debug")?.isBooleanLiteral(true) == true
    ) {
      report(
          annotationEntry,
          "@EnableWebSecurity(debug = true) logs sensitive request data; " +
              "remove 'debug = true' outside of local troubleshooting.",
      )
    }
  }
}
