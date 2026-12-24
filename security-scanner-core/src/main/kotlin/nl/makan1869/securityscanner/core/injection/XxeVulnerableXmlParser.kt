package nl.makan1869.securityscanner.core.injection

import com.intellij.psi.PsiElement
import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.hasAnnotation
import nl.makan1869.securityscanner.psi.receiverName
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

/**
 * Reports XML parser factories that are created without XXE hardening in the same function (or in
 * the same class for a `@Bean` method). The factory is considered hardened when the scope sets a
 * feature, property or attribute such as `disallow-doctype-decl`, `FEATURE_SECURE_PROCESSING`,
 * `ACCESS_EXTERNAL_DTD` or `SUPPORT_DTD`.
 *
 * Noncompliant:
 * ```kotlin
 * val factory = DocumentBuilderFactory.newInstance()
 * val reader = SAXReader()
 * ```
 *
 * Compliant:
 * ```kotlin
 * val factory = DocumentBuilderFactory.newInstance()
 * factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
 * ```
 */
class XxeVulnerableXmlParser(config: Config) :
    SecurityRule(config, OwaspCategory.A05, "XML parsers should be hardened against XXE.") {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val factory = factoryName(expression) ?: return
    if (!isHardened(scopeOf(expression))) {
      report(
          expression,
          "$factory is created without XXE hardening; disable DTDs " +
              "(disallow-doctype-decl) or set FEATURE_SECURE_PROCESSING and restrict " +
              "ACCESS_EXTERNAL_DTD.",
      )
    }
  }

  private fun factoryName(call: KtCallExpression): String? {
    val name = call.calleeName ?: return null
    val receiver = call.receiverName
    return when {
      name in CONSTRUCTORS && receiver == null -> name
      name == "newInstance" && receiver in INSTANCE_FACTORIES -> receiver
      name == "newFactory" && receiver == "XMLInputFactory" -> receiver
      name == "createXMLReader" && receiver == "XMLReaderFactory" -> receiver
      else -> null
    }
  }

  private fun scopeOf(call: KtCallExpression): PsiElement {
    val function = call.getParentOfType<KtNamedFunction>(strict = true)
    val owner = function?.getParentOfType<KtClassOrObject>(strict = true)
    return when {
      function == null ->
          call.getParentOfType<KtClassOrObject>(strict = true) ?: call.containingFile
      function.hasAnnotation("Bean") && owner != null -> owner
      else -> function
    }
  }

  private fun isHardened(scope: PsiElement): Boolean =
      scope.collectDescendantsOfType<KtCallExpression>().any { it.isHardeningCall() } ||
          scope.collectDescendantsOfType<KtBinaryExpression>().any {
            it.left?.text in EXPAND_PROPERTIES && it.right?.text == "false"
          }

  private fun KtCallExpression.isHardeningCall(): Boolean {
    val name = calleeName.orEmpty()
    return when (name) {
      "setFeature",
      "setProperty",
      "setAttribute" -> argumentExpressions.any { argument -> MARKERS.any { it in argument.text } }
      "setExpandEntityReferences" -> argumentExpressions.firstOrNull()?.text == "false"
      else -> "harden" in name.lowercase() || "secure" in name.lowercase()
    }
  }

  private companion object {
    val CONSTRUCTORS = setOf("SAXReader", "SAXBuilder")
    val INSTANCE_FACTORIES =
        setOf(
            "DocumentBuilderFactory",
            "SAXParserFactory",
            "XMLInputFactory",
            "TransformerFactory",
            "SchemaFactory",
        )
    val EXPAND_PROPERTIES = setOf("isExpandEntityReferences", "expandEntityReferences")
    val MARKERS =
        listOf(
            "disallow-doctype-decl",
            "external-general-entities",
            "FEATURE_SECURE_PROCESSING",
            "ACCESS_EXTERNAL_DTD",
            "ACCESS_EXTERNAL_SCHEMA",
            "SUPPORT_DTD",
            "IS_SUPPORTING_EXTERNAL_ENTITIES",
        )
  }
}
