package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class XPathInjectionTest {

  private val rule = XPathInjection(Config.empty)

  private fun lint(code: String) = rule.lint(code, compile = false)

  @Test
  fun `reports dynamic expressions on xpath receivers`() {
    val code =
        """
        fun f(xpath: XPath, doc: Document, name: String) {
            xpath.evaluate("//user[@name='${'$'}name']", doc)
            xpath.compile("//user[@name='" + name + "']")
            val expr = "//a[@id=${'$'}name]"
            xpath.evaluate(expr, doc)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(3)
  }

  @Test
  fun `reports with xpath import and local created from newXPath`() {
    val code =
        """
        import javax.xml.xpath.XPathFactory
        fun f(doc: Document, name: String) {
            val p = XPathFactory.newInstance().newXPath()
            p.evaluate("//a[@id=${'$'}name]", doc)
            doc.selectNodes(String.format("//a[@id='%s']", name))
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(2)
  }

  @Test
  fun `reports dom4j valueOf`() {
    val code =
        """
        import org.dom4j.Node
        fun f(node: Node, name: String) {
            node.valueOf("@id=${'$'}name")
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(1)
  }

  @Test
  fun `does not report constants and variable placeholders`() {
    val code =
        """
        import javax.xml.xpath.XPath
        const val BASE = "//user"
        fun f(xpath: XPath, doc: Document, name: String) {
            xpath.evaluate("//user[@name=${'$'}name]".let { "//user" }, doc)
            xpath.evaluate("//user", doc)
            xpath.evaluate("${'$'}BASE/a", doc)
            xpath.compile(expression)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(0)
  }

  @Test
  fun `does not report look-alike apis`() {
    val code =
        """
        import javax.xml.xpath.XPath
        fun f(name: String) {
            Pattern.compile("a${'$'}name")
            String.valueOf("a${'$'}name")
            val r = Regex("a${'$'}name")
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(0)
  }

  @Test
  fun `does not report without xpath context`() {
    val code =
        """
        fun f(engine: Engine, name: String) {
            engine.evaluate("a${'$'}name")
            engine.compile("a${'$'}name")
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(0)
  }
}
