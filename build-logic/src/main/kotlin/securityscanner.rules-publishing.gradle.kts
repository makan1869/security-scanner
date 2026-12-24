// A published rule module: rule conventions plus a sources jar and a Dokka-generated javadoc jar.
import com.vanniktech.maven.publish.JavadocJar
import com.vanniktech.maven.publish.KotlinJvm
import com.vanniktech.maven.publish.SourcesJar

plugins {
  id("securityscanner.rules")
  id("securityscanner.publishing")
  id("securityscanner.rule-docs")
  id("org.jetbrains.dokka-javadoc")
}

mavenPublishing {
  configure(
      KotlinJvm(
          javadocJar = JavadocJar.Dokka(tasks.named("dokkaGeneratePublicationJavadoc")),
          sourcesJar = SourcesJar.Sources(),
      )
  )
}
