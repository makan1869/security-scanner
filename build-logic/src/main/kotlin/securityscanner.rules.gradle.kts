// Conventions for a published rule module: the Kotlin conventions plus the project's own
// architecture rules, which also check the module's build script (see architecture-rules/).
plugins { id("securityscanner.kotlin") }

dependencies { detektPlugins(project(":architecture-rules")) }

detekt { source.from(files("build.gradle.kts")) }
