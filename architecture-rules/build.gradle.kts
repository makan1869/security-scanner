// Detekt rules that guard this project's own architecture. Not published; applied to the rule
// modules by the securityscanner.rules convention plugin.
plugins { id("securityscanner.kotlin") }

description = "Detekt rules that enforce the module structure of security-scanner."

dependencies {
  compileOnly(libs.detekt.psi.utils)
  testImplementation(libs.detekt.psi.utils)
}
