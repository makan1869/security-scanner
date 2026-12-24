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
 * Reports JAX-RS resource methods that change state (`@POST`, `@PUT`, `@PATCH`, `@DELETE`) and have
 * no Quarkus security annotation. The annotations are `@RolesAllowed`, `@Authenticated`,
 * `@PermissionsAllowed` and `@DenyAll`. The method or its class must have one of them. An explicit
 * `@PermitAll` is a conscious decision, so the rule does not report it. The rule ignores interface
 * methods without a body (such as REST client interfaces).
 *
 * The rule only sees annotations. Configuration can also secure endpoints, such as
 * `quarkus.security.jaxrs.deny-unannotated-endpoints=true`,
 * `quarkus.security.jaxrs.default-roles-allowed` or HTTP permission paths
 * (`quarkus.http.auth.permission.*`). If your application secures endpoints that way, suppress the
 * rule on those classes with `@Suppress("UnsecuredMutatingEndpoint")`. Alternatively, deactivate it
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
        "Give state-changing endpoints a security annotation.",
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
          "State-changing endpoint '${function.name}' has no security annotation. Add " +
              "@RolesAllowed, @Authenticated or @PermissionsAllowed. If the endpoint is " +
              "public, add @PermitAll.",
      )
    }
  }
}
