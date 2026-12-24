import com.vanniktech.maven.publish.JavadocJar
import com.vanniktech.maven.publish.KotlinJvm
import com.vanniktech.maven.publish.SourcesJar
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
  alias(libs.plugins.kotlin.jvm)
  alias(libs.plugins.ktfmt)
  alias(libs.plugins.detekt)
  alias(libs.plugins.dokka.javadoc)
  alias(libs.plugins.maven.publish)
}

group = "io.github.makan1869"

java {
  sourceCompatibility = JavaVersion.VERSION_17
  targetCompatibility = JavaVersion.VERSION_17
}

kotlin { compilerOptions { jvmTarget.set(JvmTarget.JVM_17) } }

dependencies {
  compileOnly(libs.detekt.api)

  testImplementation(libs.detekt.api)
  testImplementation(libs.detekt.test)
  testImplementation(platform(libs.junit.bom))
  testImplementation(libs.junit.jupiter)
  testImplementation(libs.assertj.core)
  testRuntimeOnly(libs.junit.platform.launcher)

  detektPlugins(libs.detekt.rules.ruleauthors)
  detektPlugins(libs.detekt.rules.libraries)
}

detekt {
  // Govern this project's own code with every built-in rule set, on top of the default config.
  buildUponDefaultConfig = true
  allRules = true
  config.setFrom(files("config/detekt/detekt.yml"))
}

tasks.check { dependsOn(tasks.ktfmtCheck) }

tasks.test {
  useJUnitPlatform()
  systemProperty("junit.jupiter.testinstance.lifecycle.default", "per_class")
}

mavenPublishing {
  configure(
      KotlinJvm(
          javadocJar = JavadocJar.Dokka(tasks.dokkaGeneratePublicationJavadoc),
          sourcesJar = SourcesJar.Sources(),
      ),
  )
  publishToMavenCentral(automaticRelease = false)
  signAllPublications()

  coordinates(group.toString(), "security-scanner", version.toString())

  pom {
    name.set("security-scanner")
    description.set(
        "A detekt 2 rule set that scans Kotlin Spring Framework / Spring Boot code for OWASP Top 10 issues.",
    )
    inceptionYear.set("2026")
    url.set("https://github.com/makan1869/security-scanner")
    licenses {
      license {
        name.set("The Apache License, Version 2.0")
        url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
        distribution.set("repo")
      }
    }
    developers {
      developer {
        id.set("makan1869")
        name.set("Makan Sepehrifar")
        url.set("https://github.com/makan1869")
      }
    }
    scm {
      url.set("https://github.com/makan1869/security-scanner")
      connection.set("scm:git:https://github.com/makan1869/security-scanner.git")
      developerConnection.set("scm:git:ssh://git@github.com/makan1869/security-scanner.git")
    }
    issueManagement {
      system.set("GitHub")
      url.set("https://github.com/makan1869/security-scanner/issues")
    }
  }
}
