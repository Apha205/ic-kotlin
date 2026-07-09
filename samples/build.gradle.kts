// Compilable examples; never published.
plugins {
    alias(libs.plugins.kotlin.jvm)
}

dependencies {
    implementation(project(":ic-kotlin"))
    implementation(libs.okhttp)
}
