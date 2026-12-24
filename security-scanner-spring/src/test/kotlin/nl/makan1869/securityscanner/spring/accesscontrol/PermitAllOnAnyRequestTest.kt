package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class PermitAllOnAnyRequestTest {

  private val rule = PermitAllOnAnyRequest(Config.empty)

  @Test
  fun `reports anyRequest permitAll`() {
    val code =
        """
        fun f(http: HttpSecurity) = http.authorizeHttpRequests { it.anyRequest().permitAll() }.build()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports legacy authorizeRequests chain`() {
    val code =
        """
        fun f(http: HttpSecurity) { http.authorizeRequests().anyRequest().permitAll().and().httpBasic() }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports requestMatchers catch-all pattern`() {
    val code =
        """
        fun f(http: HttpSecurity) = http.authorizeHttpRequests { it.requestMatchers("/**").permitAll() }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports antMatchers and mvcMatchers catch-all`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.authorizeRequests().antMatchers("/**").permitAll()
            http.authorizeRequests().mvcMatchers("/api/**", "/**").permitAll()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports kotlin dsl anyRequest`() {
    val code =
        """
        fun f(http: HttpSecurity) { http { authorizeHttpRequests { authorize(anyRequest, permitAll) } } }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports kotlin dsl catch-all pattern`() {
    val code =
        """
        fun f(http: HttpSecurity) { http { authorizeHttpRequests { authorize("/**", permitAll) } } }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports webflux anyExchange`() {
    val code =
        """
        fun f(http: ServerHttpSecurity) = http.authorizeExchange { it.anyExchange().permitAll() }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports webflux pathMatchers catch-all`() {
    val code =
        """
        fun f(http: ServerHttpSecurity) = http.authorizeExchange { it.pathMatchers("/**").permitAll() }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports webflux dsl anyExchange`() {
    val code =
        """
        fun f(http: ServerHttpSecurity) { http { authorizeExchange { authorize(anyExchange, permitAll) } } }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report specific paths`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.authorizeHttpRequests {
                it.requestMatchers("/public/**").permitAll().anyRequest().authenticated()
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report anyRequest authenticated`() {
    val code =
        """
        fun f(http: HttpSecurity) = http.authorizeHttpRequests { it.anyRequest().authenticated() }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report method specific catch-all`() {
    val code =
        """
        fun f(http: HttpSecurity) { http.authorizeHttpRequests { it.requestMatchers(HttpMethod.GET, "/**").permitAll() } }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report kotlin dsl authenticated`() {
    val code =
        """
        fun f(http: HttpSecurity) { http { authorizeHttpRequests { authorize(anyRequest, authenticated) } } }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `reports permitAll on catch-all with a mutating method`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.authorizeHttpRequests {
                it.requestMatchers(HttpMethod.POST, "/**").permitAll()
                it.requestMatchers(HttpMethod.DELETE, "/**").permitAll()
            }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports permitAll on a method without path`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.authorizeHttpRequests { it.requestMatchers(HttpMethod.PUT).permitAll() }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports mutating catch-all in the Kotlin DSL`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http { authorizeHttpRequests { authorize(HttpMethod.POST, "/**", permitAll) } }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report safe method catch-alls or specific paths`() {
    val code =
        """
        fun f(http: HttpSecurity) {
            http.authorizeHttpRequests {
                it.requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()
                it.requestMatchers(HttpMethod.GET, "/**").permitAll()
                it.requestMatchers(HttpMethod.POST, "/api/login").permitAll()
                it.requestMatchers(HttpMethod.POST, "/**").authenticated()
            }
        }
        fun g(http: HttpSecurity) {
            http { authorizeHttpRequests { authorize(HttpMethod.GET, "/**", permitAll) } }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
