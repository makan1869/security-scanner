package nl.makan1869.securityscanner.spring.design

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.hasAnnotation
import nl.makan1869.securityscanner.psi.simpleTypeName
import nl.makan1869.securityscanner.spring.REQUEST_MAPPING_ANNOTATIONS
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

/**
 * Reports `@RequestBody` and `@ModelAttribute` handler parameters that the code does not validate.
 * Without `@Valid` or `@Validated`, Spring binds untrusted input into the object without
 * enforcement of bean validation constraints. The rule skips handlers in a class annotated with
 * `@Validated`. It also skips parameters of a type that bean validation does not apply to (see
 * `ignoredTypes`).
 *
 * Noncompliant:
 * ```kotlin
 * @PostMapping("/users")
 * fun create(@RequestBody user: UserDto) = service.create(user)
 * ```
 *
 * Compliant:
 * ```kotlin
 * @PostMapping("/users")
 * fun create(@Valid @RequestBody user: UserDto) = service.create(user)
 * ```
 */
class MissingRequestBodyValidation(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A06,
        "Validate request body and model attribute parameters.",
    ) {

  @Configuration("Simple names of parameter types for which bean validation makes no sense.")
  private val ignoredTypes: List<String> by
      config(
          listOf(
              "String",
              "CharSequence",
              "Char",
              "Boolean",
              "Byte",
              "Short",
              "Int",
              "Long",
              "Float",
              "Double",
              "Number",
              "Any",
              "ByteArray",
              "Array",
              "Map",
              "MutableMap",
              "HashMap",
              "LinkedHashMap",
              "List",
              "MutableList",
              "ArrayList",
              "Set",
              "MutableSet",
              "Collection",
              "JsonNode",
              "ObjectNode",
              "ArrayNode",
              "Resource",
              "InputStream",
              "MultipartFile",
              "MultiValueMap",
          ),
      )

  override fun visitNamedFunction(function: KtNamedFunction) {
    super.visitNamedFunction(function)
    if (!function.hasAnnotation(*REQUEST_MAPPING_ANNOTATIONS.toTypedArray())) return
    if (function.isInValidatedClass()) return
    function.valueParameters.filter(::isUnvalidatedInput).forEach { parameter ->
      val kind = if (parameter.hasAnnotation("RequestBody")) "@RequestBody" else "@ModelAttribute"
      report(
          parameter,
          "The code does not validate $kind parameter '${parameter.name}'. " +
              "Add @Valid or @Validated.",
      )
    }
  }

  private fun KtNamedFunction.isInValidatedClass(): Boolean =
      getParentOfType<KtClassOrObject>(strict = true)?.hasAnnotation("Validated") == true

  private fun isUnvalidatedInput(parameter: KtParameter): Boolean =
      parameter.hasAnnotation("RequestBody", "ModelAttribute") &&
          !parameter.hasAnnotation("Valid", "Validated") &&
          simpleTypeName(parameter) !in ignoredTypes

  private fun simpleTypeName(parameter: KtParameter): String? =
      parameter.typeReference
          ?.text
          ?.substringBefore('<')
          ?.substringAfterLast('.')
          ?.removeSuffix("?")
          ?.trim()
}
