package nl.makan1869.securityscanner.spring.design

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.hasAnnotation
import nl.makan1869.securityscanner.psi.simpleTypeName
import nl.makan1869.securityscanner.spring.REQUEST_MAPPING_ANNOTATIONS
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtAnnotationEntry
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

/**
 * Reports `@RequestBody` and `@ModelAttribute` handler parameters that the code does not validate.
 * Without `@Valid` or `@Validated`, Spring binds untrusted input into the object without
 * enforcement of bean validation constraints. The rule skips handlers in a class annotated with
 * `@Validated`. It also skips parameters of a type that bean validation does not apply to (see
 * `ignoredTypes`).
 *
 * The rule also skips a parameter type that the same file declares as a top-level final class
 * without supertypes and without annotations. Such a type has no constraints, so `@Valid` has no
 * effect. Annotations on functions and on type arguments, for example `List<@NotBlank String>`,
 * also count. A superclass or a subclass can add constraints, so the rule reports open, abstract
 * and sealed classes, interfaces and classes with supertypes. It also reports types that other
 * files declare, because the rule cannot read them.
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
 *
 * data class ScanRequest(val path: String)
 *
 * @PostMapping("/scan")
 * fun scan(@RequestBody request: ScanRequest) = service.scan(request.path)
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
          simpleTypeName(parameter) !in ignoredTypes &&
          !parameter.hasLocalTypeWithoutConstraints()

  private fun KtParameter.hasLocalTypeWithoutConstraints(): Boolean {
    val name = simpleTypeName(this)
    val type =
        containingKtFile.declarations.filterIsInstance<KtClass>().singleOrNull {
          name != null && it.name == name
        }
    return type != null &&
        type.isFinalWithoutSupertypes() &&
        type.collectDescendantsOfType<KtAnnotationEntry>().isEmpty()
  }

  private fun KtClass.isFinalWithoutSupertypes(): Boolean =
      !isInterface() && superTypeListEntries.isEmpty() && NON_FINAL_MODIFIERS.none(::hasModifier)

  private fun simpleTypeName(parameter: KtParameter): String? =
      parameter.typeReference
          ?.text
          ?.substringBefore('<')
          ?.substringAfterLast('.')
          ?.removeSuffix("?")
          ?.trim()

  private companion object {
    val NON_FINAL_MODIFIERS =
        listOf(KtTokens.OPEN_KEYWORD, KtTokens.ABSTRACT_KEYWORD, KtTokens.SEALED_KEYWORD)
  }
}
