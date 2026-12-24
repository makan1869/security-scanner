// Conventions for publishing a module to Maven Central as io.github.makan1869:<module name>.
plugins { id("com.vanniktech.maven.publish") }

group = "io.github.makan1869"

mavenPublishing {
  publishToMavenCentral(automaticRelease = false)
  signAllPublications()

  coordinates(group.toString(), project.name, version.toString())

  pom {
    name.set(project.name)
    description.set(provider { project.description })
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
