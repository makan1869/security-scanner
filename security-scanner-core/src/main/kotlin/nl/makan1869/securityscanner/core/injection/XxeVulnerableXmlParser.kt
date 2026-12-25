package nl.makan1869.securityscanner.core.injection

import com.intellij.psi.PsiElement
import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.hasAnnotation
import nl.makan1869.securityscanner.psi.isBooleanLiteral
import nl.makan1869.securityscanner.psi.isConstantString
import nl.makan1869.securityscanner.psi.receiverExpression
import nl.makan1869.securityscanner.psi.receiverName
import nl.makan1869.securityscanner.psi.resolveLocalValue
import nl.makan1869.securityscanner.psi.selectorName
import nl.makan1869.securityscanner.psi.unwrapParentheses
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

/**
 * Reports XML parser factories that have no XXE hardening in the same function. For a `@Bean`
 * method, the rule examines the same class. A setting hardens the factory only when its value is
 * correct. The rule accepts a value that is not a literal.
 *
 * Set `disallow-doctype-decl` and `FEATURE_SECURE_PROCESSING` to `true`. Set
 * `external-general-entities`, `external-parameter-entities`, `load-external-dtd`, `SUPPORT_DTD`
 * and `IS_SUPPORTING_EXTERNAL_ENTITIES` to `false`. Set `ACCESS_EXTERNAL_DTD`,
 * `ACCESS_EXTERNAL_SCHEMA` and `ACCESS_EXTERNAL_STYLESHEET` to the empty string.
 *
 * You cannot harden a JAXB `Unmarshaller`. The rule reports `unmarshal` of a file, stream or
 * reader. Parse the input with a hardened parser first. Then give the `XMLStreamReader` or
 * `SAXSource` to `unmarshal`. See the OWASP XML External Entity Prevention Cheat Sheet.
 *
 * Noncompliant:
 * ```kotlin
 * val factory = DocumentBuilderFactory.newInstance()
 * val reader = SAXReader()
 * val order = JAXBContext.newInstance(Order::class.java).createUnmarshaller().unmarshal(file)
 * ```
 *
 * Compliant:
 * ```kotlin
 * val factory = DocumentBuilderFactory.newInstance()
 * factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
 * ```
 */
class XxeVulnerableXmlParser(config: Config) :
    SecurityRule(config, OwaspCategory.A05, "Harden XML parsers against XXE.") {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    checkUnmarshal(expression)
    val factory = factoryName(expression) ?: return
    if (!isHardened(scopeOf(expression))) {
      report(
          expression,
          "$factory has no XXE hardening. Disable DTDs (disallow-doctype-decl). " +
              "Alternatively, set " +
              "FEATURE_SECURE_PROCESSING. Also restrict ACCESS_EXTERNAL_DTD.",
      )
    }
  }

  private fun checkUnmarshal(call: KtCallExpression) {
    if (call.calleeName != "unmarshal" || !call.isJaxbUnmarshaller()) return
    val input = call.argument(0) ?: return
    if (!isParsedSafely(input, call)) {
      report(
          call,
          "You cannot harden a JAXB Unmarshaller against XXE. Parse the input with a hardened " +
              "XMLInputFactory or SAXParserFactory first. Then unmarshal the XMLStreamReader or " +
              "SAXSource.",
      )
    }
  }

  private fun KtCallExpression.isJaxbUnmarshaller(): Boolean {
    val receiver = receiverExpression?.unwrapParentheses() ?: return false
    val local = receiver.resolveLocalValue()
    val name =
        (receiver as? KtNameReferenceExpression)?.getReferencedName()
            ?: (receiver as? KtDotQualifiedExpression)?.selectorName
    return receiver.containsCallTo("createUnmarshaller") ||
        local.containsCallTo("createUnmarshaller") ||
        name != null &&
            name.contains("unmarshaller", ignoreCase = true) &&
            containingKtFile.text.let { "JAXBContext" in it || "xml.bind" in it }
  }

  private fun KtExpression.containsCallTo(name: String): Boolean =
      this is KtCallExpression && calleeName == name ||
          collectDescendantsOfType<KtCallExpression> { it.calleeName == name }.isNotEmpty()

  private fun isParsedSafely(input: KtExpression, call: KtCallExpression): Boolean {
    val function = call.getParentOfType<KtNamedFunction>(strict = true)
    val declared =
        input is KtNameReferenceExpression &&
            function?.valueParameters?.any {
              it.name == input.getReferencedName() &&
                  it.typeReference?.text?.trimEnd('?')?.substringAfterLast('.') in SAFE_INPUT_TYPES
            } == true
    val builtHere = SAFE_BUILDERS.any { it in input.resolveLocalValue().text }
    return declared || builtHere && function != null && isHardened(function)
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

  // A setting hardens only with the right value. Values that are not literals pass the check.
  private fun KtCallExpression.hardensSetting(): Boolean {
    val key = argument(0)?.text?.lowercase().orEmpty()
    val required = REQUIREMENTS.entries.firstOrNull { it.key in key }?.value
    val value = argument(1)?.unwrapParentheses()
    return required != null && (value == null || value.hardens(required))
  }

  private fun KtExpression.hardens(required: Required): Boolean {
    val literal = isBooleanLiteral(true) || isBooleanLiteral(false) || isConstantString()
    return !literal ||
        when (required) {
          Required.TRUE -> isBooleanLiteral(true)
          Required.FALSE -> isBooleanLiteral(false)
          Required.EMPTY -> constantStringValue() == ""
        }
  }

  private fun KtCallExpression.isHardeningCall(): Boolean {
    val name = calleeName.orEmpty()
    return when (name) {
      "setFeature",
      "setProperty",
      "setAttribute" -> hardensSetting()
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
    val SAFE_INPUT_TYPES =
        setOf("XMLStreamReader", "XMLEventReader", "SAXSource", "StAXSource", "DOMSource", "Source")
    val SAFE_BUILDERS =
        listOf(
            "createXMLStreamReader",
            "createXMLEventReader",
            "createXMLReader",
            "SAXSource",
            "StAXSource",
            "DOMSource",
        )
    val REQUIREMENTS: Map<String, Required> =
        listOf("disallow-doctype-decl", "feature_secure_processing", "secure-processing")
            .associateWith { Required.TRUE } +
            listOf(
                    "external-general-entities",
                    "external-parameter-entities",
                    "load-external-dtd",
                    "support_dtd",
                    "supportdtd",
                    "is_supporting_external_entities",
                    "issupportingexternalentities",
                )
                .associateWith { Required.FALSE } +
            listOf(
                    "access_external_dtd",
                    "accessexternaldtd",
                    "access_external_schema",
                    "accessexternalschema",
                    "access_external_stylesheet",
                    "accessexternalstylesheet",
                )
                .associateWith { Required.EMPTY }
  }

  private enum class Required {
    TRUE,
    FALSE,
    EMPTY,
  }
}
