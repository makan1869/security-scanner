// Runs the security-scanner rules on the source code of another project. See EVAL.md.
rootProject.name = "security-scanner-eval"

dependencyResolutionManagement {
  repositories {
    // Only the local build of the rules comes from Maven Local.
    mavenLocal { content { includeGroup("io.github.makan1869") } }
    mavenCentral()
  }
}
