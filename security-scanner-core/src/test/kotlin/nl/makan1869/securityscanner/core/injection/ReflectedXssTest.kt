package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class ReflectedXssTest {

  private val rule = ReflectedXss(Config.empty)

  private fun lint(code: String) = rule.lint(code, compile = false)

  @Test
  fun `reports request data in html`() {
    val code =
        """
        fun doGet(request: HttpServletRequest, response: HttpServletResponse) {
            val name = request.getParameter("name")
            response.writer.println("<p>Hello ${'$'}name</p>")
            response.writer.print("<b>" + request.getHeader("X-Name") + "</b>")
            response.getWriter().write("<i>${'$'}{request.queryString}</i>")
            val html = "<div>${'$'}{request.pathInfo}</div>"
            response.writer.append(html)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(4)
  }

  @Test
  fun `reports format and writer variable`() {
    val code =
        """
        fun service(req: HttpServletRequest, resp: HttpServletResponse) {
            val out = resp.writer
            out.printf("<p>%s</p>", req.getParameter("q"))
            out.println("<p>" + req.getParameter("q"))
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(2)
  }

  @Test
  fun `does not report encoded values`() {
    val code =
        """
        fun doGet(request: HttpServletRequest, response: HttpServletResponse) {
            val name = Encode.forHtml(request.getParameter("name"))
            response.writer.println("<p>Hello ${'$'}name</p>")
            response.writer.println("<p>" + StringEscapeUtils.escapeHtml4(request.getParameter("a")) + "</p>")
            response.writer.println("<p>${'$'}{Jsoup.clean(request.getParameter("b"), Safelist.basic())}</p>")
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(0)
  }

  @Test
  fun `does not report safe content types or non html output`() {
    val code =
        """
        fun doGet(request: HttpServletRequest, response: HttpServletResponse) {
            response.contentType = "application/json"
            response.writer.println("<p>${'$'}{request.getParameter("name")}</p>")
        }
        fun doPost(request: HttpServletRequest, response: HttpServletResponse) {
            response.setContentType("text/plain")
            response.writer.println("<p>${'$'}{request.getParameter("name")}</p>")
        }
        fun doPut(request: HttpServletRequest, response: HttpServletResponse) {
            response.writer.println("Hello ${'$'}{request.getParameter("name")}")
            response.writer.println("<p>Hello</p>")
            response.writer.println("<p>${'$'}{request.getAttribute("name")}</p>")
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(0)
  }

  @Test
  fun `does not report without a servlet request or with annotated handlers`() {
    val code =
        """
        fun render(request: Foo, response: HttpServletResponse, name: String) {
            response.writer.println("<p>${'$'}{request.getParameter("name")}</p>")
        }
        fun page(response: HttpServletResponse, @RequestParam name: String) {
            response.writer.println("<p>${'$'}name</p>")
        }
        fun other(request: HttpServletRequest, log: Logger) {
            log.println("<p>${'$'}{request.getParameter("name")}</p>")
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(0)
  }
}
