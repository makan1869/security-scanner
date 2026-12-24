package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class RedisScriptInjectionTest {

  private val rule = RedisScriptInjection(Config.empty)

  private fun lint(code: String) = rule.lint(code, compile = false)

  @Test
  fun `reports dynamic script creation`() {
    val code =
        """
        fun f(key: String) {
            RedisScript.of<Long>("return redis.call('get', '${'$'}key')", Long::class.java)
            DefaultRedisScript<Long>("return '" + key + "'", Long::class.java)
            DefaultRedisScript<Long>().apply { setScriptText("return ${'$'}key") }
            val s = DefaultRedisScript<Long>()
            s.scriptText = "return ${'$'}key"
        }
        """
            .trimIndent()
    val findings = lint(code)
    assertThat(findings).hasSize(4)
    assertThat(findings.first().message).startsWith("[A05:2025]").contains("KEYS / ARGV")
  }

  @Test
  fun `reports eval and reports execute only once`() {
    val code =
        """
        fun f(connection: RedisConnection, redisTemplate: RedisTemplate<String, String>, key: String) {
            connection.scriptingCommands().eval("return '${'$'}key'".toByteArray(), ReturnType.INTEGER, 0)
            connection.eval("return '${'$'}key'", ReturnType.INTEGER, 0)
            val script = "return '${'$'}key'"
            connection.eval(script, ReturnType.INTEGER, 0)
            redisTemplate.execute(RedisScript.of<Long>("return '${'$'}key'", Long::class.java), listOf(key))
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(4)
  }

  @Test
  fun `reports request handler input`() {
    val code =
        """
        @PostMapping("/s")
        fun f(@RequestBody script: String) {
            RedisScript.of<Long>(script, Long::class.java)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(1)
  }

  @Test
  fun `does not report constant scripts or resources`() {
    val code =
        """
        const val LUA = "return 1"

        fun f(connection: RedisConnection, redisTemplate: RedisTemplate<String, String>, key: String) {
            RedisScript.of<Long>("return redis.call('get', KEYS[1])", Long::class.java)
            RedisScript.of<Long>(LUA, Long::class.java)
            DefaultRedisScript<Long>().apply { setLocation(ClassPathResource("a.lua")) }
            DefaultRedisScript<Long>().apply { setScriptSource(ResourceScriptSource(ClassPathResource("a.lua"))) }
            connection.eval("return 1", ReturnType.INTEGER, 1, key)
            engine.eval("var x = '${'$'}key'")
            redisTemplate.execute(script, listOf(key))
            Optional.of("x${'$'}key")
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }
}
