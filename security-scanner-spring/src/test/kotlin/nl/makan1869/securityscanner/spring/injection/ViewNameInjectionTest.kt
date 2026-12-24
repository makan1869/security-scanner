package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class ViewNameInjectionTest {

  private val rule = ViewNameInjection(Config.empty)

  @Test
  fun `reports a returned request parameter`() {
    val code =
        """
        @Controller
        class C {
            @GetMapping("/a")
            fun a(@RequestParam name: String): String = name

            @GetMapping("/b")
            fun b(@PathVariable name: String): String {
                return "pages/" + name
            }

            @GetMapping("/c")
            fun c(@RequestHeader("X") h: String) = "pages/${'$'}h"
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `reports a value derived through a local value`() {
    val code =
        """
        @Controller
        class C {
            @GetMapping("/a")
            fun a(@RequestParam name: String): String {
                val view = "pages/${'$'}name"
                return view
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports ModelAndView and view name setters`() {
    val code =
        """
        @Controller
        class C {
            @GetMapping("/a")
            fun a(@RequestParam n: String): ModelAndView {
                val mav = ModelAndView(n)
                mav.viewName = n
                mav.setViewName("x" + n)
                return mav
            }

            @GetMapping("/b")
            fun b(@CookieValue n: String) = Rendering.view(n).build()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(4)
  }

  @Test
  fun `does not report REST controllers or ResponseBody`() {
    val code =
        """
        @RestController
        class R {
            @GetMapping("/a")
            fun a(@RequestParam name: String): String = name
        }

        @Controller
        class C {
            @ResponseBody
            @GetMapping("/b")
            fun b(@RequestParam name: String): String = name
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report redirect or forward prefixes`() {
    val code =
        """
        @Controller
        class C {
            @GetMapping("/a")
            fun a(@RequestParam n: String): String = "redirect:" + n

            @GetMapping("/b")
            fun b(@RequestParam n: String) = "forward:${'$'}n"
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report allow-listed views`() {
    val code =
        """
        @Controller
        class C {
            @GetMapping("/a")
            fun a(@RequestParam name: String): String =
                when (name) {
                    "home" -> "pages/home"
                    else -> "pages/error"
                }

            @GetMapping("/b")
            fun b(@RequestParam name: String): String {
                if (name !in allowed) return "error"
                return "pages/" + name
            }

            @GetMapping("/c")
            fun c(@RequestParam name: String) = views[name] ?: "error"

            @GetMapping("/d")
            fun d(@RequestParam name: String): String {
                val view = if (name == "x") "x" else "y"
                return view
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report constants or non handlers`() {
    val code =
        """
        @Controller
        class C {
            @GetMapping("/a")
            fun a(model: Model, @RequestParam name: String): String {
                model.addAttribute("n", name)
                return "pages/home"
            }

            fun helper(@RequestParam name: String) = name
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
