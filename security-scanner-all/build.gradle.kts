import com.vanniktech.maven.publish.JavaLibrary
import com.vanniktech.maven.publish.JavadocJar
import com.vanniktech.maven.publish.SourcesJar

// No code of its own: a single coordinate that brings in every security-scanner rule set.
plugins {
  `java-library`
  id("securityscanner.publishing")
}

description =
    "All security-scanner detekt rule sets: security-scanner-core, security-scanner-spring and " +
        "security-scanner-quarkus."

dependencies {
  api(project(":security-scanner-core"))
  api(project(":security-scanner-spring"))
  api(project(":security-scanner-quarkus"))
}

mavenPublishing {
  configure(JavaLibrary(javadocJar = JavadocJar.Empty(), sourcesJar = SourcesJar.Empty()))
}
