package nl.makan1869.securityscanner.core.accesscontrol

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class ZipSlipTest {

  private val rule = ZipSlip(Config.empty)

  private fun lint(body: String) =
      rule.lint(
          """
          import java.util.zip.ZipInputStream
          fun f(zis: ZipInputStream, zip: ZipFile, dir: File) {
              $body
          }
          """
              .trimIndent(),
          compile = false,
      )

  @Test
  fun `reports nextEntry loop`() {
    val findings =
        lint(
            """
            var entry = zis.nextEntry
            while (entry != null) {
                val target = File(dir, entry.name)
                entry = zis.nextEntry
            }
            """
                .trimIndent(),
        )
    assertThat(findings).hasSize(1)
    assertThat(findings.single().message).startsWith("[A01:2025]")
  }

  @Test
  fun `reports getNextEntry and getName`() {
    assertThat(lint("val e = zis.getNextEntry(); File(dir, e.getName())")).hasSize(1)
  }

  @Test
  fun `reports direct nextEntry name`() {
    assertThat(lint("File(dir, zis.nextEntry!!.name)")).hasSize(1)
  }

  @Test
  fun `reports also pattern`() {
    val code =
        """
        var entry: ZipEntry?
        while (zis.nextEntry.also { entry = it } != null) {
            dir.resolve(entry!!.name)
        }
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(1)
  }

  @Test
  fun `reports commons compress and tar entries`() {
    assertThat(lint("val a = zis.nextZipEntry; File(dir, a.name)")).hasSize(1)
    assertThat(lint("val a = zis.getNextTarEntry(); Paths.get(dir.path, a.name)")).hasSize(1)
  }

  @Test
  fun `reports for loop over entries`() {
    assertThat(lint("for (e in zip.entries()) { File(dir, e.name) }")).hasSize(1)
    assertThat(lint("for (e in zip.entries().asSequence()) { Path.of(dir.path, e.name) }"))
        .hasSize(1)
  }

  @Test
  fun `reports lambda over entries and stream`() {
    assertThat(lint("zip.entries().asSequence().forEach { dir.resolve(it.name) }")).hasSize(1)
    assertThat(lint("zip.stream().forEach { e -> File(\"${'$'}{dir.path}/${'$'}{e.name}\") }"))
        .hasSize(1)
  }

  @Test
  fun `reports name through a local val`() {
    val code =
        """
        val e = zis.nextEntry
        val name = e.name
        File(dir, name)
        """
            .trimIndent()
    assertThat(lint(code)).hasSize(1)
  }

  @Test
  fun `reports entry parameter`() {
    val code =
        """
        import java.util.zip.ZipEntry
        fun g(entry: ZipEntry, dir: File) = dir.resolve(entry.name)
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).hasSize(1)
  }

  @Test
  fun `does not report when normalised and checked`() {
    val code =
        """
        val e = zis.nextEntry
        val target = File(dir, e.name).canonicalFile
        require(target.path.startsWith(dir.canonicalPath))
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
    val resolved =
        """
        val e = zis.nextEntry
        val target = dir.toPath().resolve(e.name).normalize()
        check(target.startsWith(dir.toPath()))
        """
            .trimIndent()
    assertThat(lint(resolved)).isEmpty()
  }

  @Test
  fun `does not report a normalisation without containment check`() {
    assertThat(lint("val e = zis.nextEntry; dir.toPath().resolve(e.name).normalize()")).hasSize(1)
  }

  @Test
  fun `does not report reduced names`() {
    assertThat(lint("val e = zis.nextEntry; File(dir, FilenameUtils.getName(e.name))")).isEmpty()
    assertThat(lint("val e = zis.nextEntry; File(dir, File(e.name).name)")).isEmpty()
    assertThat(lint("val e = zis.nextEntry; dir.resolve(Paths.get(e.name).fileName)")).isEmpty()
  }

  @Test
  fun `does not report names that are not used as paths`() {
    val code =
        """
        val e = zis.nextEntry
        log.info("entry " + e.name)
        names[e.name] = e.isDirectory
        File(dir, "fixed")
        """
            .trimIndent()
    assertThat(lint(code)).isEmpty()
  }

  @Test
  fun `does not report unrelated code`() {
    val code =
        """
        fun g(item: Item, dir: File) {
            val e = item.next()
            File(dir, e.name)
            Color.entries.forEach { File(dir, it.name) }
        }
        """
            .trimIndent()
    assertThat(rule.lint(code, compile = false)).isEmpty()
  }
}
