package nl.makan1869.securityscanner.quarkus.misconfiguration

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.isInImport
import org.jetbrains.kotlin.psi.KtAnnotationEntry

/**
 * Reports `@TestSecurity` (from `quarkus-test-security`) outside test sources. The annotation
 * replaces the authenticated identity and bypasses authentication and authorization, so it must
 * never ship in production code. The default configuration excludes test source sets, so only
 * production code is analysed.
 *
 * Noncompliant:
 * ```kotlin
 * @TestSecurity(user = "admin", roles = ["admin"])
 * @Path("/admin")
 * class AdminResource
 * ```
 *
 * Compliant:
 * ```kotlin
 * @RolesAllowed("admin")
 * @Path("/admin")
 * class AdminResource
 * ```
 */
class TestSecurityInProductionCode(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A02,
        "@TestSecurity must not be used in production code.",
    ) {

  override fun visitAnnotationEntry(annotationEntry: KtAnnotationEntry) {
    super.visitAnnotationEntry(annotationEntry)
    if (annotationEntry.shortName?.asString() == "TestSecurity" && !annotationEntry.isInImport()) {
      report(
          annotationEntry,
          "@TestSecurity disables authentication; remove it from production code and use it " +
              "in test sources only.",
      )
    }
  }
}
