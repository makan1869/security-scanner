pluginManagement {
  includeBuild("build-logic")
  repositories {
    gradlePluginPortal()
    mavenCentral()
  }
}

dependencyResolutionManagement {
  repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
  repositories { mavenCentral() }
}

rootProject.name = "security-scanner"

include(
    "security-scanner-core",
    "security-scanner-spring",
    "security-scanner-quarkus",
    "security-scanner-all",
    "architecture-rules",
)
