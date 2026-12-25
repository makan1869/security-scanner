package nl.makan1869.securityscanner.quarkus.accesscontrol

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class PathTraversalTest {

  private val rule = PathTraversal(Config.empty)

  @Test
  fun `reports File built from path param`() {
    val code =
        """
        @GET
        @Path("{name}")
        fun download(@PathParam("name") name: String) = File(baseDir, name)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports Paths get and Path of`() {
    val code =
        """
        @GET
        fun a(@RestQuery name: String) {
            Paths.get("/data/${'$'}name")
            Path.of(base, name)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports resolve`() {
    val code =
        """
        @GET
        fun a(@QueryParam("n") n: String) = baseDir.resolve(n)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports file streams`() {
    val code =
        """
        @POST
        fun a(@FormParam("n") n: String) {
            FileInputStream(n)
            FileWriter(n)
            FileOutputStream(File(n))
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `reports Files read of user path once`() {
    val code =
        """
        @GET
        fun a(@RestQuery n: String) = Files.readAllBytes(Paths.get(n))
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports Files with derived local value once`() {
    val code =
        """
        @GET
        fun a(@RestQuery n: String): ByteArray {
            val path = Paths.get(base, n)
            return Files.readAllBytes(path)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports request body property`() {
    val code =
        """
        @POST
        fun a(request: UploadRequest) = File(baseDir, request.path)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports upload file name method`() {
    val code =
        """
        @POST
        fun upload(@RestForm file: FileUpload) {
            Files.copy(file.uploadedFile(), baseDir.resolve(file.fileName()))
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports upload file name property`() {
    val code =
        """
        @POST
        fun upload(@RestForm file: FileUpload) = File(baseDir, file.fileName)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports local derived from upload name`() {
    val code =
        """
        @POST
        fun upload(@RestForm file: FileUpload) {
            val name = file.fileName()
            File(baseDir, name)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports inside lambda`() {
    val code =
        """
        @GET
        fun a(@RestQuery n: String) = run { File(n) }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports in reactive route`() {
    val code =
        """
        @Route(path = "/f")
        fun a(@Param n: String) = File(n)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report file name reduction`() {
    val code =
        """
        @GET
        fun a(@RestQuery n: String) {
            File(baseDir, FilenameUtils.getName(n))
            File(baseDir, File(n).name)
            File(baseDir, Paths.get(n).fileName.toString())
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report upload temp file`() {
    val code =
        """
        @POST
        fun upload(@RestForm file: FileUpload) = Files.readAllBytes(file.uploadedFile())
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report constant paths`() {
    val code =
        """
        @GET
        fun a(@RestQuery n: String) = File("/etc/app.conf")
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report outside request handlers`() {
    val code =
        """
        fun a(n: String) = File(n)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `reports File built from GraphQL and WebSocket parameters`() {
    val code =
        """
        import org.eclipse.microprofile.graphql.Query
        class A {
            @Query
            fun file(name: String) = File(baseDir, name).readText()
            @OnTextMessage
            fun message(name: String) = File(baseDir, name).readText()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not treat a Query annotation without a GraphQL import as user input`() {
    val code =
        """
        class A {
            @Query
            fun file(name: String) = File(baseDir, name).readText()
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
