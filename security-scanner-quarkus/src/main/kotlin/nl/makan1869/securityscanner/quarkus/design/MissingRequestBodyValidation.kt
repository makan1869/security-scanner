package nl.makan1869.securityscanner.quarkus.design

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.hasAnnotation
import nl.makan1869.securityscanner.quarkus.bodyParameter
import nl.makan1869.securityscanner.quarkus.isRequestHandler
import nl.makan1869.securityscanner.quarkus.typeName
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtParameter

/**
 * Reports JAX-RS request body parameters and `@BeanParam` parameters that the code does not
 * validate. Without `@Valid`, Quarkus binds untrusted input into the object without enforcement of
 * bean validation constraints. The rule skips parameters of a type that bean validation does not
 * apply to (see `ignoredTypes`).
 *
 * Noncompliant:
 * ```kotlin
 * @POST
 * fun create(user: UserDto) = service.create(user)
 * ```
 *
 * Compliant:
 * ```kotlin
 * @POST
 * fun create(@Valid user: UserDto) = service.create(user)
 * ```
 */
class MissingRequestBodyValidation(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A06,
        "Validate request body and bean parameters.",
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
              "BigDecimal",
              "BigInteger",
              "UUID",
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
              "InputStream",
              "File",
              "Path",
              "JsonObject",
              "JsonArray",
              "Buffer",
              "FileUpload",
              "Multi",
              "Uni",
          ),
      )

  override fun visitNamedFunction(function: KtNamedFunction) {
    super.visitNamedFunction(function)
    if (!function.isRequestHandler()) return
    val candidates =
        listOfNotNull(function.bodyParameter) +
            function.valueParameters.filter { it.hasAnnotation("BeanParam") }
    candidates
        .filter { !it.hasAnnotation("Valid") && it.typeName !in ignoredTypes }
        .forEach { parameter ->
          val kind = if (parameter.isBeanParam()) "@BeanParam" else "Request body"
          report(
              parameter,
              "The code does not validate $kind parameter '${parameter.name}'. Add @Valid.",
          )
        }
  }

  private fun KtParameter.isBeanParam(): Boolean = hasAnnotation("BeanParam")
}
