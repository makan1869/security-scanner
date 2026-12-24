package nl.makan1869.securityscanner.rules.integrity

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.internal.argument
import nl.makan1869.securityscanner.internal.argumentExpressions
import nl.makan1869.securityscanner.internal.calleeName
import nl.makan1869.securityscanner.internal.receiverName
import nl.makan1869.securityscanner.internal.selectorName
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtAnnotationEntry
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtSuperTypeCallEntry
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

/**
 * Reports deserialization that can instantiate attacker-chosen classes: Java native serialization
 * (`ObjectInputStream`, `XMLDecoder`, `SerializationUtils.deserialize`, Spring's
 * `JdkSerializationRedisSerializer` / `DefaultDeserializer` and the HTTP invoker remoting
 * exporters), unrestricted `XStream`, Jackson default typing and `@JsonTypeInfo(use = CLASS)`,
 * snakeyaml's general-purpose `Constructor`, and Kryo without required class registration. Use a
 * data format with a fixed schema, or restrict deserializable types with an allow-list.
 *
 * Noncompliant:
 * ```kotlin
 * val value = ObjectInputStream(input).readObject()
 * val mapper = ObjectMapper().apply { enableDefaultTyping() }
 * val yaml = Yaml()
 * @JsonTypeInfo(use = JsonTypeInfo.Id.CLASS) interface Event
 * ```
 *
 * Compliant:
 * ```kotlin
 * val stream = ObjectInputStream(input).apply { objectInputFilter = filter }
 * val yaml = Yaml(SafeConstructor(LoaderOptions()))
 * @JsonTypeInfo(use = JsonTypeInfo.Id.NAME) interface Event
 * ```
 */
class UnsafeDeserialization(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A08,
        "Untrusted data should not be deserialized into arbitrary types.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    sinkOf(expression)?.let { reportSink(expression, it) }
  }

  override fun visitSuperTypeCallEntry(call: KtSuperTypeCallEntry) {
    super.visitSuperTypeCallEntry(call)
    val name = call.calleeExpression.typeReference?.text?.substringAfterLast('.')
    val isUnsafe =
        name in ALWAYS_UNSAFE_TYPES ||
            name == OBJECT_INPUT_STREAM && !call.isGuarded(OBJECT_INPUT_STREAM_GUARDS)
    if (isUnsafe && name != null) reportSink(call, name)
  }

  override fun visitAnnotationEntry(annotationEntry: KtAnnotationEntry) {
    super.visitAnnotationEntry(annotationEntry)
    if (annotationEntry.shortName?.asString() != "JsonTypeInfo") return
    val use =
        annotationEntry.argument("use")
            ?: annotationEntry.valueArguments
                .firstOrNull { it.getArgumentName() == null }
                ?.getArgumentExpression()
    val kind = use?.referencedName()
    if (kind in POLYMORPHIC_CLASS_IDS) {
      reportSink(annotationEntry, "@JsonTypeInfo(use = Id.$kind)")
    }
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    val target = expression.left?.referencedName()
    if (
        expression.operationToken == KtTokens.EQ &&
            target == "isRegistrationRequired" &&
            expression.right?.text == "false"
    ) {
      reportSink(expression, "Kryo isRegistrationRequired = false")
    }
  }

  private fun sinkOf(call: KtCallExpression): String? {
    val name = call.calleeName ?: return null
    return when {
      name in ALWAYS_UNSAFE_CALLS -> "$name()"
      name == "deserialize" && call.receiverName == "SerializationUtils" ->
          "SerializationUtils.deserialize()"
      name == "Yaml" && call.usesGeneralPurposeConstructor() -> "snakeyaml Yaml with Constructor"
      else -> unguardedSinkOf(call, name) ?: jacksonOrKryoSinkOf(call, name)
    }
  }

  private fun unguardedSinkOf(call: KtCallExpression, name: String): String? =
      when {
        name == OBJECT_INPUT_STREAM && !call.isGuarded(OBJECT_INPUT_STREAM_GUARDS) ->
            OBJECT_INPUT_STREAM
        name == "XStream" && !call.isGuarded(XSTREAM_GUARDS) -> "XStream without a type allow-list"
        else -> null
      }

  private fun jacksonOrKryoSinkOf(call: KtCallExpression, name: String): String? {
    val arguments = call.argumentExpressions
    return when {
      name == "setRegistrationRequired" && arguments.singleOrNull()?.text == "false" ->
          "Kryo setRegistrationRequired(false)"
      name == "activateDefaultTyping" &&
          arguments.any { it.text.contains("LaissezFaireSubTypeValidator") } ->
          "activateDefaultTyping(LaissezFaireSubTypeValidator)"
      else -> null
    }
  }

  private fun KtCallExpression.usesGeneralPurposeConstructor(): Boolean {
    val first = argumentExpressions.firstOrNull() ?: return true
    return (first as? KtCallExpression)?.calleeName == "Constructor"
  }

  // True if the enclosing function or class mentions one of the guards.
  private fun KtElement.isGuarded(guards: Set<String>): Boolean {
    val scopes =
        listOfNotNull(
            getParentOfType<KtNamedFunction>(strict = true),
            getParentOfType<KtClassOrObject>(strict = true),
        )
    return scopes.any { scope -> guards.any { scope.text.contains(it) } }
  }

  private fun KtExpression.referencedName(): String? =
      (this as? KtNameReferenceExpression)?.getReferencedName() ?: selectorName

  private fun reportSink(element: KtElement, sink: String) {
    report(
        element,
        "Unsafe deserialization via $sink can instantiate attacker-chosen classes; use a " +
            "schema-based format or restrict the allowed types.",
    )
  }

  private companion object {
    const val OBJECT_INPUT_STREAM = "ObjectInputStream"
    val ALWAYS_UNSAFE_CALLS =
        setOf(
            "XMLDecoder",
            "enableDefaultTyping",
            "JdkSerializationRedisSerializer",
            "DefaultDeserializer",
            "HttpInvokerServiceExporter",
            "RemoteInvocationSerializingExporter",
        )
    val ALWAYS_UNSAFE_TYPES =
        setOf("HttpInvokerServiceExporter", "RemoteInvocationSerializingExporter")
    val POLYMORPHIC_CLASS_IDS = setOf("CLASS", "MINIMAL_CLASS")
    val OBJECT_INPUT_STREAM_GUARDS = setOf("resolveClass", "ObjectInputFilter", "objectInputFilter")
    val XSTREAM_GUARDS =
        setOf("allowTypes", "addPermission", "setupDefaultSecurity", "allowTypeHierarchy")
  }
}
