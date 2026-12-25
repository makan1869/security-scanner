package nl.makan1869.securityscanner.spring.accesscontrol

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class PathTraversalTest {

  private val rule = PathTraversal(Config.empty)

  @Test
  fun `reports File built from request param`() {
    val code =
        """
        @GetMapping("/download")
        fun download(@RequestParam name: String) = File(baseDir, name)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports Paths get and Path of`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@PathVariable name: String) {
            Paths.get("/data/${'$'}name")
            Path.of(base, name)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `reports resolve with user input`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@RequestParam name: String) = baseDir.resolve(name)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports resources and streams`() {
    val code =
        """
        @PostMapping("/a")
        fun a(@RequestParam name: String) {
            FileSystemResource("/data/" + name)
            UrlResource("file:/data/${'$'}name")
            FileInputStream(name)
            ClassPathResource(name)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(4)
  }

  @Test
  fun `reports uploaded original filename`() {
    val code =
        """
        @PostMapping("/upload")
        fun upload(@RequestPart file: MultipartFile) {
            file.transferTo(File(baseDir, file.originalFilename!!))
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports uploaded filename via local value`() {
    val code =
        """
        @PostMapping("/upload")
        fun upload(@RequestParam("f") file: MultipartFile) {
            val name = file.originalFilename
            FileOutputStream(File(baseDir, name))
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports file writer in request mapping`() {
    val code =
        """
        @RequestMapping("/a", method = [RequestMethod.POST])
        fun a(@RequestBody body: String) { FileWriter(body) }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report outside request handlers`() {
    val code =
        """
        fun a(@RequestParam name: String) = File(baseDir, name)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report non user input`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@RequestParam name: String) = File(baseDir, "fixed.txt")
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report uploaded file bytes or generated name`() {
    val code =
        """
        @PostMapping("/upload")
        fun upload(@RequestPart file: MultipartFile) {
            File(baseDir, UUID.randomUUID().toString()).writeBytes(file.bytes)
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report FilenameUtils getName`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@RequestParam name: String) = File(baseDir, FilenameUtils.getName(name))
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report fileName normalisation`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@RequestParam name: String) = baseDir.resolve(Paths.get(name).fileName.toString())
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report file name of upload reduced`() {
    val code =
        """
        @PostMapping("/upload")
        fun upload(@RequestPart file: MultipartFile) {
            File(baseDir, FilenameUtils.getName(file.originalFilename))
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `does not report a property named like a parameter`() {
    val code =
        """
        @GetMapping("/a")
        fun a(@RequestParam name: String) = File(baseDir, config.name)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(0)
  }

  @Test
  fun `reports File built from shell command parameters`() {
    val code =
        """
        @ShellMethod("Show a file")
        fun show(@ShellOption file: String) = File(baseDir, file).readText()

        @Command(command = "read")
        fun read(file: String) = Paths.get(file)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(2)
  }

  @Test
  fun `does not report a shell command that uses only the file name`() {
    val code =
        """
        @ShellMethod
        fun show(file: String) = File(baseDir, FilenameUtils.getName(file))
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }

  @Test
  fun `reports File built from a GraphQL argument`() {
    val code =
        """
        @QueryMapping
        fun file(@Argument name: String) = File(baseDir, name).readText()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `reports Paths built from a STOMP message payload and destination variable`() {
    val code =
        """
        @MessageMapping("/upload/{dir}")
        fun upload(@DestinationVariable dir: String, @Payload name: String) {
            Paths.get(dir)
            File(baseDir, name)
        }
        @SubscribeMapping("/files")
        fun files(name: String) = File(baseDir, name)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(3)
  }

  @Test
  fun `does not report a GraphQL parameter without Argument annotation`() {
    val code =
        """
        @QueryMapping
        fun file(env: DataFetchingEnvironment, name: String) = File(baseDir, name).readText()
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
