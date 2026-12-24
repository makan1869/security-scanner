package nl.makan1869.securityscanner.core.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class NoSqlInjectionTest {

  private val rule = NoSqlInjection(Config.empty)

  private fun lint(code: String) = rule.lint(code, compile = false)

  @Test
  fun `reports dynamic mongodb driver queries`() {
    val code =
        """
        fun f(name: String, prefix: String) {
            Document.parse("{ 'age': ${'$'}name }")
            BsonDocument.parse("{ 'n': '" + name + "' }")
            BasicDBObject.parse("{ 'n': '${'$'}name' }")
            Filters.where("this.n == '${'$'}name'")
            Filters.regex("n", "^${'$'}prefix")
            val json = "{ 'n': '${'$'}name' }"
            Document.parse(json)
        }
        """
            .trimIndent()
    val findings = lint(code)
    assertThat(findings).hasSize(6)
    assertThat(findings.first().message).startsWith("[A05:2025]").contains("MongoDB")
  }

  @Test
  fun `reports elasticsearch wrapper queries`() {
    val code =
        """
        import org.elasticsearch.index.query.QueryBuilders

        fun f(name: String) {
            QueryBuilders.wrapperQuery("{ \"term\": \"${'$'}name\" }")
            QueryBuilders.wrapperQuery("{ \"term\": \"${'$'}name\" }".toByteArray())
            wrapper("{ ${'$'}name }")
        }
        """
            .trimIndent()
    val findings = lint(code)
    assertThat(findings).hasSize(3)
    assertThat(findings.first().message).contains("Elasticsearch")
  }

  @Test
  fun `does not report safe usages`() {
    val code =
        """
        const val J = "{ a: 1 }"

        fun f(name: String, pattern: String) {
            Document.parse("{ 'a': 1 }")
            Document.parse(J)
            Document.parse(name)
            Filters.where("this.a == 1")
            Filters.eq("n", name)
            Filters.regex("n", "^abc")
            Filters.regex("n", pattern)
            Filters.regex("n", "^" + Pattern.quote(pattern))
            LocalDate.parse("${'$'}name")
            Pattern.compile("${'$'}name")
            Jsoup.parse("${'$'}name")
            QueryBuilders.wrapperQuery("{ \"match_all\": {} }")
            wrapper("{ ${'$'}name }")
            other.where("${'$'}name")
            engine.execute("${'$'}name")
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }
}
