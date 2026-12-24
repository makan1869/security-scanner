package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.findAnnotation
import nl.makan1869.securityscanner.psi.hasAnnotation
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType

/**
 * Reports exported `@RepositoryRestResource` interfaces without method security. Spring Data REST
 * then exposes full CRUD endpoints for the repository, so authorization relies only on URL rules
 * elsewhere. Add `@PreAuthorize` or a similar annotation. Alternatively, set `exported = false`.
 *
 * Noncompliant:
 * ```kotlin
 * @RepositoryRestResource
 * interface UserRepository : CrudRepository<User, Long>
 * ```
 *
 * Compliant:
 * ```kotlin
 * @RepositoryRestResource
 * @PreAuthorize("hasRole('ADMIN')")
 * interface UserRepository : CrudRepository<User, Long>
 * ```
 */
class UnprotectedRepositoryRestResource(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A01,
        "Give exported Spring Data REST repositories method security.",
    ) {

  override fun visitClass(klass: KtClass) {
    super.visitClass(klass)
    if (isUnprotectedExport(klass)) {
      report(
          klass,
          "Spring Data REST exports repository '${klass.name}' without method security. " +
              "Add @PreAuthorize. Alternatively, set exported = false.",
      )
    }
  }

  private fun isUnprotectedExport(klass: KtClass): Boolean {
    val resource = klass.findAnnotation("RepositoryRestResource")
    return klass.isInterface() &&
        resource != null &&
        resource.argument("exported")?.text != "false" &&
        !klass.hasAnnotation(*SECURITY_ANNOTATIONS) &&
        klass.collectDescendantsOfType<KtNamedFunction>().none {
          it.hasAnnotation(*SECURITY_ANNOTATIONS)
        }
  }

  private companion object {
    val SECURITY_ANNOTATIONS = arrayOf("PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed")
  }
}
