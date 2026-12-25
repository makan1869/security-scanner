// Generates docs/rules/ from the rule sources and config.yml of all modules. It also checks that
// the committed pages are current.
import securityscanner.docs.GenerateRuleDocs
import securityscanner.docs.VerifyRuleDocs

plugins { base }

private val docsDirectory = layout.projectDirectory.dir("docs/rules")

private val ruleFiles =
    fileTree(layout.projectDirectory) {
      include("*/src/main/kotlin/**/*.kt", "*/src/main/resources/config/config.yml")
      exclude("**/build/**")
    }

private val generate =
    tasks.register<GenerateRuleDocs>("generateRuleDocs") {
      group = "documentation"
      description = "Generates docs/rules/ from the rule sources."
      rootDirectory.set(layout.projectDirectory)
      sources.from(ruleFiles)
      outputDirectory.set(docsDirectory)
    }

private val verify =
    tasks.register<VerifyRuleDocs>("verifyRuleDocs") {
      group = "verification"
      description = "Fails when docs/rules/ is out of date."
      rootDirectory.set(layout.projectDirectory)
      sources.from(ruleFiles)
      committedDirectory.set(docsDirectory)
      committedFiles.from(fileTree(docsDirectory))
      renderedDirectory.set(layout.buildDirectory.dir("ruleDocs"))
      mustRunAfter(generate)
    }

tasks.named("check") { dependsOn(verify) }
