package nl.makan1869.securityscanner.spring.integrity

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.calleeName
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtSuperTypeCallEntry

/**
 * Reports Spring components that deserialize with Java native serialization:
 * `JdkSerializationRedisSerializer`, `DefaultDeserializer` and the HTTP invoker remoting exporters
 * `HttpInvokerServiceExporter` and `RemoteInvocationSerializingExporter` (also when subclassed).
 * Use a JSON or other schema-based serializer instead. Plain JVM deserialization sinks such as
 * `ObjectInputStream` are covered by the `UnsafeDeserialization` rule of the core rule set.
 *
 * Noncompliant:
 * ```kotlin
 * val serializer = JdkSerializationRedisSerializer()
 * val exporter = HttpInvokerServiceExporter()
 * class Exporter : RemoteInvocationSerializingExporter()
 * ```
 *
 * Compliant:
 * ```kotlin
 * val serializer = GenericJackson2JsonRedisSerializer()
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
    val name = expression.calleeName
    if (name in UNSAFE_TYPES && name != null) reportSink(expression, name)
  }

  override fun visitSuperTypeCallEntry(call: KtSuperTypeCallEntry) {
    super.visitSuperTypeCallEntry(call)
    val name = call.calleeExpression.typeReference?.text?.substringAfterLast('.')
    if (name in EXPORTER_TYPES && name != null) reportSink(call, name)
  }

  private fun reportSink(element: KtElement, sink: String) {
    report(
        element,
        "Unsafe deserialization via $sink can instantiate attacker-chosen classes; use a " +
            "schema-based format or restrict the allowed types.",
    )
  }

  private companion object {
    val EXPORTER_TYPES = setOf("HttpInvokerServiceExporter", "RemoteInvocationSerializingExporter")
    val UNSAFE_TYPES =
        EXPORTER_TYPES + setOf("JdkSerializationRedisSerializer", "DefaultDeserializer")
  }
}
