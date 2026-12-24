plugins { `kotlin-dsl` }

dependencies {
  implementation(plugin(libs.plugins.kotlin.jvm))
  implementation(plugin(libs.plugins.ktfmt))
  implementation(plugin(libs.plugins.detekt))
  implementation(plugin(libs.plugins.dokka.javadoc))
  implementation(plugin(libs.plugins.maven.publish))
}

/** Maps a plugin from the version catalog to the Maven coordinates of its marker artifact. */
fun plugin(plugin: Provider<PluginDependency>): Provider<String> =
    plugin.map { "${it.pluginId}:${it.pluginId}.gradle.plugin:${it.version.requiredVersion}" }
