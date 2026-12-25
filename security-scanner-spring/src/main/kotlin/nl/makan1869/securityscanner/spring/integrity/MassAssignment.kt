package nl.makan1869.securityscanner.spring.integrity

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.hasAnnotation
import nl.makan1869.securityscanner.spring.REQUEST_MAPPING_ANNOTATIONS
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType

/**
 * Reports `@RequestBody` and `@ModelAttribute` handler parameters whose type is a persistent entity
 * (mass assignment). Binding request data straight into an entity lets clients set fields such as
 * `id`, `role` or `owner`. Bind the request to a DTO. Copy the allowed fields instead.
 *
 * Noncompliant:
 * ```kotlin
 * @Entity
 * class User(var id: Long, var role: String)
 *
 * @PostMapping("/users")
 * fun create(@RequestBody user: User) = repository.save(user)
 * ```
 *
 * Compliant:
 * ```kotlin
 * @PostMapping("/users")
 * fun create(@RequestBody request: CreateUserRequest) = repository.save(request.toEntity())
 * ```
 */
class MassAssignment(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A08,
        "Do not bind request data directly to persistent entities.",
    ) {

  @Configuration("Regular expression matching simple type names that are persistent entities.")
  private val entityTypePattern: Regex by config(".*Entity") { Regex(it) }

  override fun visitNamedFunction(function: KtNamedFunction) {
    super.visitNamedFunction(function)
    if (!function.hasAnnotation(*REQUEST_MAPPING_ANNOTATIONS.toTypedArray())) return
    val entities =
        function.containingKtFile
            .collectDescendantsOfType<KtClassOrObject>()
            .filter { it.hasAnnotation(*ENTITY_ANNOTATIONS.toTypedArray()) }
            .mapNotNullTo(mutableSetOf()) { it.name }
    function.valueParameters
        .filter { it.hasAnnotation("RequestBody", "ModelAttribute") }
        .filter { isEntity(simpleTypeName(it), entities) }
        .forEach { parameter ->
          report(
              parameter,
              "Parameter '${parameter.name}' binds request data directly to entity " +
                  "'${simpleTypeName(parameter)}'. Use a DTO to prevent mass assignment.",
          )
        }
  }

  private fun isEntity(type: String?, entities: Set<String>): Boolean =
      type != null && (type in entities || entityTypePattern.matches(type))

  private fun simpleTypeName(parameter: KtParameter): String? =
      parameter.typeReference
          ?.text
          ?.substringBefore('<')
          ?.substringAfterLast('.')
          ?.removeSuffix("?")
          ?.trim()

  private companion object {
    val ENTITY_ANNOTATIONS = setOf("Entity", "Document", "Table", "Node", "RedisHash")
  }
}
