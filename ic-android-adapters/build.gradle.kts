plugins {
    alias(libs.plugins.kotlin.jvm)
}

dependencies {
    api(project(":ic-agent"))
    api(libs.kotlinx.coroutines.core)
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.kotlin.test)
    testRuntimeOnly(libs.junit.platform.launcher)
}
