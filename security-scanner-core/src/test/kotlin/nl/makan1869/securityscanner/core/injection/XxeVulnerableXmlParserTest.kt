package nl.makan1869.securityscanner.core.injection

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

  @Test
  fun `reports settings with a value that does not harden`() {
    val code =
        """
        fun a() {
            val f = DocumentBuilderFactory.newInstance()
            f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false)
        }
        fun b() {
            val f = TransformerFactory.newInstance()
            f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "all")
        }
        fun c() {
            val f = XMLInputFactory.newInstance()
            f.setProperty(XMLInputFactory.SUPPORT_DTD, true)
        }
        fun d() {
            val f = SAXParserFactory.newInstance()
            f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, false)
        }
        fun e() {
            val f = SAXParserFactory.newInstance()
            f.setXIncludeAware(false)
            f.isExpandEntityReferences = true
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(5)
  }

  @Test
  fun `accepts hardening with other markers and non literal values`() {
    val code =
        """
        fun a() {
            val f = DocumentBuilderFactory.newInstance()
            f.setFeature("http://xml.org/sax/features/external-general-entities", false)
        }
        fun b() {
            val f = DocumentBuilderFactory.newInstance()
            f.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)
        }
        fun c() {
            val f = DocumentBuilderFactory.newInstance()
            f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", enabled)
        }
        fun d() {
            val f = TransformerFactory.newInstance()
            f.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "")
        }
        fun e() {
            val f = XMLInputFactory.newInstance()
            f.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false)
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `reports unmarshal with a JAXB unmarshaller`() {
    val code =
        """
        fun a(file: File) = JAXBContext.newInstance(Order::class.java).createUnmarshaller().unmarshal(file)
        fun b(file: File) {
            val unmarshaller = ctx.createUnmarshaller()
            unmarshaller.unmarshal(StringReader(xml))
        }
        class C {
            private val jaxbUnmarshaller = JAXBContext.newInstance(A::class.java).createUnmarshaller()
            fun c(s: InputStream) = jaxbUnmarshaller.unmarshal(s)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(3)
  }

  @Test
  fun `does not report unmarshal of a hardened reader`() {
    val code =
        """
        fun a(stream: InputStream) {
            val xif = XMLInputFactory.newInstance()
            xif.setProperty(XMLInputFactory.SUPPORT_DTD, false)
            val reader = xif.createXMLStreamReader(stream)
            ctx.createUnmarshaller().unmarshal(reader)
        }
        fun b(source: SAXSource) = ctx.createUnmarshaller().unmarshal(source)
        fun c(xml: String) {
            val spf = SAXParserFactory.newInstance()
            spf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            val src = SAXSource(spf.newSAXParser().xmlReader, InputSource(StringReader(xml)))
            ctx.createUnmarshaller().unmarshal(src)
        }
        fun d(x: Foo) = other.unmarshal(x)
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `reports unmarshal of a reader from an unhardened factory`() {
    val code =
        """
        fun a(stream: InputStream) {
            val xif = XMLInputFactory.newInstance()
            val reader = xif.createXMLStreamReader(stream)
            ctx.createUnmarshaller().unmarshal(reader)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(2)
  }
}
