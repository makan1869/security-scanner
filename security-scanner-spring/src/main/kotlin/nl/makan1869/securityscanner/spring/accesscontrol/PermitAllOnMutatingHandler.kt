package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.findAnnotation
import nl.makan1869.securityscanner.psi.hasAnnotation
import org.jetbrains.kotlin.psi.KtNamedFunction

private val MUTATING_MAPPINGS =
    arrayOf("PostMapping", "PutMapping", "PatchMapping", "DeleteMapping")
private val AUTHORIZATION_ANNOTATIONS = listOf("PreAuthorize", "PostAuthorize")
private val MUTATING_METHOD = Regex("""\b(POST|PUT|PATCH|DELETE)\b""")

/**
 * Reports `@PreAuthorize("permitAll()")` and `@PostAuthorize("permitAll()")` on a handler that
 * changes state. The annotation tells readers that the handler is protected, but it lets everybody
 * call the handler. It also overrides a stricter rule in the security configuration. Require a role
 * or an authenticated user. See the OWASP Authorization Cheat Sheet.
 *
 * The rule checks handlers with `@PostMapping`, `@PutMapping`, `@PatchMapping`, `@DeleteMapping`
 * and `@RequestMapping(method = [RequestMethod.POST])` (or PUT, PATCH, DELETE). The rule does not
 * report GET handlers or other expressions.
 *
 * Noncompliant:
 * ```kotlin
 * @PreAuthorize("permitAll()")
 * @PostMapping("/orders")
 * fun create(@RequestBody order: Order) = service.create(order)
 * ```
 *
 * Compliant:
 * ```kotlin
 * @PreAuthorize("hasRole('USER')")
 * @PostMapping("/orders")
 * fun create(@RequestBody order: Order) = service.create(order)
 *
 * @PreAuthorize("permitAll()")
 * @GetMapping("/health")
 * fun health() = "ok"
 * ```
 */
class PermitAllOnMutatingHandler(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A01,
        "State-changing handlers should not be annotated with permitAll().",
    ) {

  override fun visitNamedFunction(function: KtNamedFunction) {
    super.visitNamedFunction(function)
    if (!function.isMutatingHandler()) return
    for (name in AUTHORIZATION_ANNOTATIONS) {
      val annotation = function.findAnnotation(name) ?: continue
      if (annotation.argument("value")?.constantStringValue()?.trim() == "permitAll()") {
        report(
            annotation,
            "@$name(\"permitAll()\") lets everybody call a handler that changes state. " +
                "Require a role or an authenticated user.",
        )
      }
    }
  }

  private fun KtNamedFunction.isMutatingHandler(): Boolean =
      hasAnnotation(*MUTATING_MAPPINGS) ||
          findAnnotation("RequestMapping")?.argument("method")?.text?.let {
            MUTATING_METHOD.containsMatchIn(it)
          } == true
}
