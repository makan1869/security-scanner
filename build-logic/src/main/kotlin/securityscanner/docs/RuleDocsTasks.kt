package securityscanner.docs

import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction

/** Shared inputs: the rule sources and `config.yml` files of all modules, relative to the root. */
abstract class RuleDocsTask : DefaultTask() {
  @get:Input abstract val moduleName: Property<String>

  @get:Internal abstract val rootDirectory: DirectoryProperty

  @get:InputFiles
  @get:PathSensitive(PathSensitivity.RELATIVE)
  abstract val sources: ConfigurableFileCollection

  protected fun render(): String =
      RuleDocsRenderer.render(
          moduleName.get(),
          rootDirectory.get().asFile,
          sources.files.filter { it.isFile },
      )
}

/** Writes the generated rules page. */
@CacheableTask
abstract class GenerateRuleDocs : RuleDocsTask() {
  @get:OutputFile abstract val outputFile: RegularFileProperty

  @TaskAction
  fun generate() {
    outputFile.get().asFile.apply {
      parentFile.mkdirs()
      writeText(render())
    }
  }
}

/** Fails when the committed rules page differs from what the sources would generate. */
abstract class VerifyRuleDocs : RuleDocsTask() {
  @get:InputFile
  @get:Optional
  @get:PathSensitive(PathSensitivity.NONE)
  abstract val committedFile: RegularFileProperty

  @get:Input abstract val displayPath: Property<String>

  @get:OutputFile abstract val renderedFile: RegularFileProperty

  @TaskAction
  fun verify() {
    val expected = render()
    renderedFile.get().asFile.apply {
      parentFile.mkdirs()
      writeText(expected)
    }
    val committed = committedFile.orNull?.asFile?.takeIf { it.isFile }?.readText()
    if (committed != expected) {
      throw GradleException(
          "${displayPath.get()} is out of date. Run ./gradlew generateRuleDocs " +
          "(the expected output is in ${renderedFile.get().asFile})"
      )
    }
  }
}
