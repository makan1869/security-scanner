// Generates docs/<module>/rules.md from the rule sources and config.yml, and checks that it is
// current.
import securityscanner.docs.GenerateRuleDocs
import securityscanner.docs.VerifyRuleDocs

plugins { base }

private val docsPath = "docs/$name/rules.md"
private val rootLayout = rootProject.layout

// Rule sources and config files of all modules (a module links to same-named rules elsewhere).
private val ruleFiles =
    rootProject.fileTree(rootProject.projectDir) {
      include("*/src/main/kotlin/**/*.kt", "*/src/main/resources/config/config.yml")
      exclude("**/build/**")
    }

private val generate =
    tasks.register<GenerateRuleDocs>("generateRuleDocs") {
      group = "documentation"
      description = "Generates $docsPath from the rule sources."
      moduleName.set(project.name)
      rootDirectory.set(rootLayout.projectDirectory)
      sources.from(ruleFiles)
      outputFile.set(rootLayout.projectDirectory.file(docsPath))
    }

private val verify =
    tasks.register<VerifyRuleDocs>("verifyRuleDocs") {
      group = "verification"
      description = "Fails when $docsPath is out of date."
      moduleName.set(project.name)
      rootDirectory.set(rootLayout.projectDirectory)
      sources.from(ruleFiles)
      committedFile.set(rootLayout.projectDirectory.file(docsPath))
      displayPath.set(docsPath)
      renderedFile.set(layout.buildDirectory.file("ruleDocs/rules.md"))
      mustRunAfter(generate)
    }

tasks.named("check") { dependsOn(verify) }
