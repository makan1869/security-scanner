import java.util.Properties

// Runs the detekt CLI with only the security-scanner rule sets on a source tree. The task reads
// the source files. It does not run the build of the scanned project.
plugins { base }

val detektVersion = "2.0.0-alpha.8"

// The version of the rules that `./gradlew publishToMavenLocal` puts in Maven Local.
val rulesVersion: String =
    providers.gradleProperty("rulesVersion").orNull
        ?: Properties()
            .apply { file("../../gradle.properties").inputStream().use { load(it) } }
            .getProperty("version")

fun Configuration.jvmRuntime() = attributes {
  attribute(Category.CATEGORY_ATTRIBUTE, objects.named(Category.LIBRARY))
  attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage.JAVA_RUNTIME))
  attribute(Bundling.BUNDLING_ATTRIBUTE, objects.named(Bundling.EXTERNAL))
  attribute(
      TargetJvmEnvironment.TARGET_JVM_ENVIRONMENT_ATTRIBUTE,
      objects.named(TargetJvmEnvironment.STANDARD_JVM),
  )
}

val cli by configurations.creating { jvmRuntime() }

val rules by
    configurations.creating {
      isTransitive = false
      jvmRuntime()
    }

dependencies {
  cli("dev.detekt:detekt-cli:$detektVersion")
  rules("io.github.makan1869:security-scanner-core:$rulesVersion")
  rules("io.github.makan1869:security-scanner-spring:$rulesVersion")
  rules("io.github.makan1869:security-scanner-quarkus:$rulesVersion")
}

tasks.register<JavaExec>("scan") {
  description = "Scans the directory in -Pinput with the security-scanner rules."
  classpath = cli
  mainClass.set("dev.detekt.cli.Main")
  isIgnoreExitValue = true
  val input = providers.gradleProperty("input")
  val report = layout.buildDirectory.file("reports/findings.sarif")
  doFirst {
    require(input.isPresent) { "Give the directory to scan with -Pinput=<path>." }
    report.get().asFile.parentFile.mkdirs()
    args(
        "--input",
        file(input.get()).absolutePath,
        "--base-path",
        file(input.get()).absolutePath,
        "--plugins",
        rules.files.joinToString(File.pathSeparator) { it.absolutePath },
        "--disable-default-rulesets",
        "--build-upon-default-config",
        "--analysis-mode",
        "light",
        "--fail-on-severity",
        "Never",
        "--report",
        "sarif:${report.get().asFile}",
    )
  }
  doLast { logger.lifecycle("Findings: ${report.get().asFile}") }
}
