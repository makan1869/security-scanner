package securityscanner.docs

import java.io.File
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction

/** Shared inputs: the rule sources and `config.yml` files of all modules, relative to the root. */
abstract class RuleDocsTask : DefaultTask() {
  @get:Internal abstract val rootDirectory: DirectoryProperty

  @get:InputFiles
  @get:PathSensitive(PathSensitivity.RELATIVE)
  abstract val sources: ConfigurableFileCollection

  protected fun render(): Map<String, String> =
      RuleDocsRenderer.render(rootDirectory.get().asFile, sources.files.filter { it.isFile })

  protected fun write(directory: File, pages: Map<String, String>) {
    directory.deleteRecursively()
    directory.mkdirs()
    pages.forEach { (name, text) -> File(directory, name).writeText(text) }
  }
}

/** Writes the generated rule pages. It removes pages of rules that no longer exist. */
@CacheableTask
abstract class GenerateRuleDocs : RuleDocsTask() {
  @get:OutputDirectory abstract val outputDirectory: DirectoryProperty

  @TaskAction
  fun generate() {
    write(outputDirectory.get().asFile, render())
  }
}

/** Fails when the committed pages differ from what the sources would generate. */
abstract class VerifyRuleDocs : RuleDocsTask() {
  @get:Internal abstract val committedDirectory: DirectoryProperty

  @get:InputFiles
  @get:PathSensitive(PathSensitivity.RELATIVE)
  abstract val committedFiles: ConfigurableFileCollection

  @get:OutputDirectory abstract val renderedDirectory: DirectoryProperty

  @TaskAction
  fun verify() {
    val expected = render()
    write(renderedDirectory.get().asFile, expected)
    val committedRoot = committedDirectory.get().asFile
    val committed =
        committedRoot
            .walkTopDown()
            .filter { it.isFile }
            .associate { it.relativeTo(committedRoot).invariantSeparatorsPath to it.readText() }
    val problems =
        (expected.keys - committed.keys).sorted().map { "missing: $it" } +
            (committed.keys - expected.keys).sorted().map { "extra: $it" } +
            expected.keys.intersect(committed.keys).filter { expected[it] != committed[it] }.sorted().map { "different: $it" }
    if (problems.isNotEmpty()) {
      throw GradleException(
          "docs/rules is out of date. Run ./gradlew generateRuleDocs.\n" +
              problems.joinToString("\n") { "  $it" }
      )
    }
  }
}
