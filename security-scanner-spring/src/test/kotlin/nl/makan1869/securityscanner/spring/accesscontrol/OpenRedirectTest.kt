package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class OpenRedirectTest {

  private val rule = OpenRedirect(Config.empty)

  @Test
  fun `reports redirect prefix concatenation`() {
    val code =
        """
        @GetMapping("/login")
        fun login(@RequestParam next: String) = "redirect:" + next
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports redirect prefix template`() {
    val code =
        """
        @GetMapping("/login")
        fun login(@RequestParam next: String): String {
            return "redirect:${'$'}next"
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports redirect template with expression`() {
    val code =
        """
        @GetMapping("/login")
        fun login(@RequestParam next: String) = "redirect:${'$'}{next.trim()}"
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports RedirectView`() {
    val code =
        """
        @GetMapping("/go")
        fun go(@RequestParam url: String) = RedirectView(url)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports sendRedirect`() {
    val code =
        """
        @GetMapping("/go")
        fun go(@RequestParam url: String, response: HttpServletResponse) { response.sendRedirect(url) }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports location header via URI create`() {
    val code =
        """
        @GetMapping("/go")
        fun go(@RequestParam url: String) = ResponseEntity.status(302).location(URI.create(url)).build<Void>()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports Location header with constant and string`() {
    val code =
        """
        @GetMapping("/go")
        fun go(@RequestParam url: String): ResponseEntity<Void> {
            ResponseEntity.status(302).header(HttpHeaders.LOCATION, url).build<Void>()
            return ResponseEntity.status(302).header("Location", url).build()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports location property assignment`() {
    val code =
        """
        @GetMapping("/go")
        fun go(@RequestParam url: String) {
            val headers = HttpHeaders()
            headers.location = URI.create(url)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports redirect through local value`() {
    val code =
        """
        @GetMapping("/go")
        fun go(@RequestParam url: String): String {
            val target = url
            return "redirect:" + target
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report fixed redirect`() {
    val code =
        """
        @GetMapping("/login")
        fun login() = "redirect:/home"
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report fixed redirect with local value`() {
    val code =
        """
        @GetMapping("/login")
        fun login(@RequestParam id: String) = "redirect:/users"
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report outside request handlers`() {
    val code =
        """
        fun go(@RequestParam url: String) = RedirectView(url)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report other headers`() {
    val code =
        """
        @GetMapping("/go")
        fun go(@RequestParam v: String) = ResponseEntity.ok().header("X-Custom", v).build<Void>()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report template without redirect prefix`() {
    val code =
        """
        @GetMapping("/go")
        fun go(@RequestParam v: String) = "page-${'$'}v"
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report inside shell commands`() {
    val code =
        """
        @ShellMethod
        fun go(url: String, response: HttpServletResponse) = response.sendRedirect(url)

        @Command
        fun next(next: String) = "redirect:" + next
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports forward with user input`() {
    val code =
        """
        @GetMapping("/f")
        fun f(@RequestParam p: String) = "forward:" + p

        @GetMapping("/g")
        fun g(@RequestParam p: String) = "forward:${'$'}p"
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports ModelAndView with redirect or forward`() {
    val code =
        """
        @GetMapping("/f")
        fun f(@RequestParam p: String) = ModelAndView("redirect:${'$'}p")

        @GetMapping("/g")
        fun g(@RequestParam p: String) = ModelAndView("forward:${'$'}p")
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports request dispatcher forward and include`() {
    val code =
        """
        @GetMapping("/f")
        fun f(@RequestParam p: String, req: HttpServletRequest, res: HttpServletResponse) {
            req.getRequestDispatcher(p).forward(req, res)
        }

        @GetMapping("/g")
        fun g(@RequestParam p: String, req: HttpServletRequest, res: HttpServletResponse) {
            val d = req.getRequestDispatcher(p)
            d.include(req, res)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report constant forwards or dispatchers`() {
    val code =
        """
        @GetMapping("/f")
        fun f(@RequestParam p: String, req: HttpServletRequest, res: HttpServletResponse) {
            req.getRequestDispatcher("/index.jsp").forward(req, res)
            req.getRequestDispatcher(p)
        }

        @GetMapping("/g")
        fun g() = "forward:/home"
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report redirects in GraphQL or message handlers`() {
    val code =
        """
        @QueryMapping
        fun go(@Argument next: String) = "redirect:" + next
        @MessageMapping("/go")
        fun go(@Payload url: String, response: HttpServletResponse) = response.sendRedirect(url)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `does not report input that only expands a fixed host template`() {
    val code =
        """
        class C(private val proxy: KoboProxy) {
            @GetMapping("/covers/{id}/{width}")
            fun cover(@PathVariable id: String, @PathVariable width: String?) =
                ResponseEntity.status(HttpStatus.TEMPORARY_REDIRECT)
                    .location(UriComponentsBuilder.fromUriString(proxy.imageHostUrl).buildAndExpand(id, width).toUri())
                    .build<Unit>()

            @GetMapping("/images/{id}")
            fun image(@PathVariable id: String, response: HttpServletResponse) =
                response.sendRedirect(
                    UriComponentsBuilder.fromHttpUrl("https://cdn.example.com/images/{id}").build().expand(id).toUriString(),
                )
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports templates that come from input or put input in the host`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@RequestParam url: String, @RequestParam id: String) =
            ResponseEntity.status(302).location(UriComponentsBuilder.fromUriString(url).buildAndExpand(id).toUri()).build<Void>()

        @GetMapping("/b")
        fun b(@RequestParam host: String) =
            ResponseEntity.status(302).location(UriComponentsBuilder.fromUriString("https://{host}/x").buildAndExpand(host).toUri()).build<Void>()

        @GetMapping("/c")
        fun c(@RequestParam path: String) =
            ResponseEntity.status(302).location(UriComponentsBuilder.fromPath("/{p}").buildAndExpand(path).toUri()).build<Void>()

        @GetMapping("/d")
        fun d(@RequestParam next: String) =
            ResponseEntity.status(302).location(UriComponentsBuilder.fromUriString("https://a.example.com/{id}").path(next).buildAndExpand("1").toUri()).build<Void>()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(4)
  }

  @Test
  fun `does not report a fixed host expansion in a local value or a redirect string`() {
    val code =
        """
        @GetMapping("/a/{id}")
        fun a(@PathVariable id: String, response: HttpServletResponse) {
            val uri = UriComponentsBuilder.fromUriString("https://cdn.example.com/{id}").buildAndExpand(id).toUri()
            response.sendRedirect(uri.toString())
        }

        @GetMapping("/b/{id}")
        fun b(@PathVariable id: String) =
            "redirect:" + UriComponentsBuilder.fromUriString("https://cdn.example.com/{id}").buildAndExpand(id).toUriString()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports an expansion after a call that changes the host`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@RequestParam id: String, @RequestParam h: String) =
            ResponseEntity.status(302).location(UriComponentsBuilder.fromUriString("https://a.example.com/{id}").host("{h}").buildAndExpand(id, h).toUri()).build<Void>()

        @GetMapping("/b")
        fun b(@RequestParam id: String, @RequestParam u: String) =
            ResponseEntity.status(302).location(UriComponentsBuilder.fromUriString("https://a.example.com/{id}").uri(URI.create("https://{u}")).buildAndExpand(id, u).toUri()).build<Void>()

        @GetMapping("/c")
        fun c(@RequestParam id: String, response: HttpServletResponse) {
            val uri = UriComponentsBuilder.fromUriString("https://a.example.com/{id}").scheme("{s}").buildAndExpand(id).toUriString()
            response.sendRedirect(uri)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `reports an expansion that fills the user info, the port or an interpolated host`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@RequestParam u: String, response: HttpServletResponse) =
            response.sendRedirect(UriComponentsBuilder.fromUriString("https://a.example.com/").userInfo("{u}").buildAndExpand(u).toUriString())

        @GetMapping("/b")
        fun b(@RequestParam p: String, response: HttpServletResponse) =
            response.sendRedirect(UriComponentsBuilder.fromUriString("https://a.example.com/").port("{p}").buildAndExpand(p).toUriString())

        @GetMapping("/c")
        fun c(@RequestParam host: String, response: HttpServletResponse) =
            response.sendRedirect(UriComponentsBuilder.fromUriString("${'$'}scheme://{host}/x").buildAndExpand(host).toUriString())
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }
}
