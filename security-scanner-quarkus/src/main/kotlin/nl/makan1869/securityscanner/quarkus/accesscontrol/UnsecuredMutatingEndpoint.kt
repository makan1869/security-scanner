package nl.makan1869.securityscanner.quarkus.accesscontrol

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.hasAnnotation
import nl.makan1869.securityscanner.quarkus.isMutatingResourceMethod
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.psiUtil.parents

private val SECURITY_ANNOTATIONS =
    arrayOf("RolesAllowed", "Authenticated", "PermissionsAllowed", "DenyAll", "PermitAll")

/**
 * Reports JAX-RS resource methods that change state (`@POST`, `@PUT`, `@PATCH`, `@DELETE`) when
 * neither the method nor its class carries a Quarkus security annotation (`@RolesAllowed`,
 * `@Authenticated`, `@PermissionsAllowed`, `@DenyAll`). An explicit `@PermitAll` is a conscious
 * decision and is not reported. Interface methods without a body (such as REST client interfaces)
 * are ignored.
 *
 * The rule only sees annotations. Endpoints can also be secured through configuration, such as
 * `quarkus.security.jaxrs.deny-unannotated-endpoints=true`,
 * `quarkus.security.jaxrs.default-roles-allowed` or HTTP permission paths
 * (`quarkus.http.auth.permission.*`). If your application secures endpoints that way, suppress the
 * rule on those classes with `@Suppress("UnsecuredMutatingEndpoint")` or deactivate it
 * (`UnsecuredMutatingEndpoint: active: false`) in the detekt configuration.
 *
 * Noncompliant:
 * ```kotlin
 * @Path("/orders")
 * class OrderResource {
 *   @DELETE
 *   @Path("{id}")
 *   fun delete(@PathParam("id") id: Long) = orders.remove(id)
 * }
 * ```
 *
 * Compliant:
 * ```kotlin
 * @Path("/orders")
 * class OrderResource {
 *   @DELETE
 *   @Path("{id}")
 *   @RolesAllowed("admin")
 *   fun delete(@PathParam("id") id: Long) = orders.remove(id)
 * }
 * ```
 */
class UnsecuredMutatingEndpoint(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A01,
        "State-changing endpoints should have a security annotation.",
    ) {

  override fun visitNamedFunction(function: KtNamedFunction) {
    super.visitNamedFunction(function)
    if (!function.isMutatingResourceMethod() || !function.hasBody()) return
    val secured =
        function.hasAnnotation(*SECURITY_ANNOTATIONS) ||
            function.parents.filterIsInstance<KtClassOrObject>().any {
              it.hasAnnotation(*SECURITY_ANNOTATIONS)
            }
    val restClient =
        function.parents.filterIsInstance<KtClassOrObject>().any {
          it.hasAnnotation("RegisterRestClient")
        }
    if (!secured && !restClient) {
      report(
          function,
          "State-changing endpoint '${function.name}' has no security annotation; add " +
              "@RolesAllowed, @Authenticated or @PermissionsAllowed, or @PermitAll if it is " +
              "meant to be public.",
      )
    }
  }
}
