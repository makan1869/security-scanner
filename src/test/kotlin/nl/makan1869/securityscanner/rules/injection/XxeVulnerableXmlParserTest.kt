package nl.makan1869.securityscanner.rules.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class XxeVulnerableXmlParserTest {

  private val rule = XxeVulnerableXmlParser(Config.empty)

  private fun lint(code: String) = rule.lint(code, compile = false)

  @Test
  fun `reports unhardened factories`() {
    val code =
        """
        fun f() {
            DocumentBuilderFactory.newInstance()
            SAXParserFactory.newInstance()
            XMLInputFactory.newInstance()
            XMLInputFactory.newFactory()
            TransformerFactory.newInstance()
            SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI)
            XMLReaderFactory.createXMLReader()
            SAXReader()
            SAXBuilder()
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(9)
  }

  @Test
  fun `message mentions the factory`() {
    val findings = lint("fun f() = DocumentBuilderFactory.newInstance()")
    assertThat(findings.single().message).contains("DocumentBuilderFactory", "[A05:2025]")
  }

  @Test
  fun `does not report hardened factories`() {
    val code =
        """
        fun a() {
            val f = DocumentBuilderFactory.newInstance()
            f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        }
        fun b() {
            val f = TransformerFactory.newInstance()
            f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
        }
        fun c() {
            val f = XMLInputFactory.newInstance()
            f.setProperty(XMLInputFactory.SUPPORT_DTD, false)
        }
        fun d() {
            val f = SchemaFactory.newInstance("x")
            f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
        }
        fun e() {
            val f = DocumentBuilderFactory.newInstance()
            f.isExpandEntityReferences = false
            f.setExpandEntityReferences(false)
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `treats hardening elsewhere in the class as sufficient for a Bean method`() {
    val code =
        """
        class Config {
            @Bean
            fun factory(): DocumentBuilderFactory = DocumentBuilderFactory.newInstance()
            fun other(f: DocumentBuilderFactory) {
                f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            }
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `hardening in another function does not count for a plain function`() {
    val code =
        """
        class Parser {
            fun parse() = DocumentBuilderFactory.newInstance()
            fun other(f: DocumentBuilderFactory) {
                f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            }
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(1)
  }
}
