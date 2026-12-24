package nl.makan1869.securityscanner.spring.injection

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class NoSqlInjectionTest {

  private val rule = NoSqlInjection(Config.empty)

  private fun lint(code: String) = rule.lint(code, compile = false)

  @Test
  fun `reports dynamic mongodb json`() {
    val code =
        """
        fun f(t: MongoTemplate, name: String, age: Int) {
            t.find(BasicQuery("{ 'name': '${'$'}name' }"), User::class.java)
            t.updateFirst(q, BasicUpdate("{ ${'$'}set: { n: '" + name + "' } }"), User::class.java)
            Document.parse("{ 'age': ${'$'}age }") // core rule set
            t.executeCommand("{ find: '${'$'}name' }")
        }
        """
            .trimIndent()
    val findings = lint(code)
    assertThat(findings).hasSize(3)
    assertThat(findings.first().message)
        .startsWith("[A05:2025]")
        .contains("MongoDB")
        .contains("Criteria")
  }

  @Test
  fun `reports local value and request handler input`() {
    val code =
        """
        fun f(t: MongoTemplate, name: String) {
            val json = "{ 'name': '${'$'}name' }"
            t.find(BasicQuery(json), User::class.java)
        }

        @PostMapping("/q")
        fun g(t: MongoTemplate, @RequestBody body: String) {
            t.find(BasicQuery(body), User::class.java)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(2)
  }

  @Test
  fun `reports elasticsearch queries`() {
    val code =
        """
        fun f(name: String) {
            ops.search(StringQuery("{ \"match\": { \"n\": \"${'$'}name\" } }"), User::class.java)
            QueryBuilders.wrapperQuery("{ \"term\": \"" + name + "\" }") // core rule set
            wrapper("{ ${'$'}name }") // core rule set
        }
        """
            .trimIndent()
    val findings = lint(code)
    assertThat(findings).hasSize(1)
    assertThat(findings.first().message).contains("Elasticsearch")
  }

  @Test
  fun `reports where clause with dynamic value`() {
    val code =
        """
        fun f(name: String) {
            Criteria.where("\${'$'}where").`is`("this.n == '${'$'}name'")
            Criteria.where("a").and("\${'$'}where").`is`(name)
        }
        """
            .trimIndent()
    val findings = lint(code)
    assertThat(findings).hasSize(2)
    assertThat(findings.first().message).contains("where")
  }

  @Test
  fun `reports regex with user input`() {
    val code =
        """
        @GetMapping("/q")
        fun f(@RequestParam pattern: String): Query {
            val a = Query(Criteria.where("n").regex(pattern))
            return Query(Criteria.where("n").regex("^" + pattern))
        }
        """
            .trimIndent()
    val findings = lint(code)
    assertThat(findings).hasSize(2)
    assertThat(findings.first().message).contains("Pattern.quote")
  }

  @Test
  fun `does not report safe usages`() {
    val code =
        """
        const val J = "{ a: 1 }"

        @GetMapping("/q")
        fun f(t: MongoTemplate, @RequestParam name: String, other: String) {
            t.find(BasicQuery("{ 'a': 1 }"), User::class.java)
            t.find(BasicQuery(J), User::class.java)
            Document.parse("{ 'a': 1 }")
            LocalDate.parse(name)
            Query(Criteria.where("n").`is`(name))
            Query(Criteria.where("n").regex("^abc"))
            Query(Criteria.where("n").regex(Pattern.quote(name)))
            Query(Criteria.where("n").regex("^" + Pattern.quote(name)))
            Query(Criteria.where("n").regex(other))
            Criteria.where("${'$'}where").`is`("this.a == 1")
            Criteria.where("n").`is`(name)
            ops.search(StringQuery("{ \"match_all\": {} }"), User::class.java)
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `reports client objects passed as query values`() {
    val code =
        """
        @PostMapping("/login")
        fun a(@RequestBody body: Map<String, Any>, @RequestParam(required = false) m: MutableMap<String, Any?>?) {
            Query(Criteria.where("user").`is`(body["user"]))
            Query(Criteria.where("user").ne(body.get("user")))
            Query(Criteria.where("user").`in`(body))
            val q = Query(body)
            Document(body)
            BasicDBObject("user", m)
        }

        @PostMapping("/n")
        fun b(@RequestBody node: JsonNode, @RequestBody any: Any) {
            Criteria.where("a").eq(node.get("a"))
            Criteria.where("a").`is`(any)
        }
        """
            .trimIndent()
    val findings = lint(code)
    assertThat(findings).hasSize(8)
    assertThat(findings.first().message).contains("operators")
  }

  @Test
  fun `does not report typed request values`() {
    val code =
        """
        @PostMapping("/login")
        fun a(
            @RequestBody body: Map<String, String>,
            @RequestParam name: String,
            @RequestParam age: Int,
            @RequestBody dto: LoginRequest,
            plain: Map<String, Any>,
        ) {
            Query(Criteria.where("user").`is`(body["user"]))
            Query(Criteria.where("user").`is`(name))
            Query(Criteria.where("age").eq(age))
            Query(Criteria.where("user").`is`(dto.user))
            Query(Criteria.where("user").`is`(plain))
            Query(Criteria.where("user").`is`(Role.valueOf(name)))
            Document("user", name)
        }

        fun notHandler(body: Map<String, Any>) {
            Query(Criteria.where("user").`is`(body))
            mapOf("a" to 1).`is`(body)
        }
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }
}
