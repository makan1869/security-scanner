// Conventions for a module that contains detekt rules: Kotlin, ktfmt, detekt on the module's own
// code, and the detekt test harness.
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
  id("org.jetbrains.kotlin.jvm")
  id("com.ncorti.ktfmt.gradle")
  id("dev.detekt")
}

private val libs = the<VersionCatalogsExtension>().named("libs")

private fun library(alias: String) = libs.findLibrary(alias).get()

java {
  sourceCompatibility = JavaVersion.VERSION_17
  targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
  compilerOptions {
    jvmTarget.set(JvmTarget.JVM_17)
    optIn.add("nl.makan1869.securityscanner.InternalSecurityScannerApi")
  }
}

dependencies {
  compileOnly(library("detekt-api"))

  testImplementation(library("detekt-api"))
  testImplementation(library("detekt-test"))
  testImplementation(platform(library("junit-bom")))
  testImplementation(library("junit-jupiter"))
  testImplementation(library("assertj-core"))
  testRuntimeOnly(library("junit-platform-launcher"))

  detektPlugins(library("detekt-rules-ruleauthors"))
  detektPlugins(library("detekt-rules-libraries"))
}

detekt {
  // Govern this project's own code with every built-in rule set, on top of the default config.
  buildUponDefaultConfig = true
  allRules = true
  config.setFrom(rootProject.layout.projectDirectory.file("config/detekt/detekt.yml"))
}

tasks.named("check") { dependsOn(tasks.named("ktfmtCheck")) }

tasks.withType<Test>().configureEach {
  useJUnitPlatform()
  systemProperty("junit.jupiter.testinstance.lifecycle.default", "per_class")
}
