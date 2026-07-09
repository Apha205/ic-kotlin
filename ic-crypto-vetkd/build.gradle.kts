plugins {
    alias(libs.plugins.kotlin.jvm)
}

dependencies {
    api(project(":ic-crypto-bls12381"))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.kotlin.test)
    testRuntimeOnly(libs.junit.platform.launcher)
}
