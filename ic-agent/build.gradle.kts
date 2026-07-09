plugins {
    alias(libs.plugins.kotlin.jvm)
}

dependencies {
    api(project(":ic-cbor"))
    api(project(":ic-candid"))
    api(project(":ic-crypto-certification"))
    api(libs.kotlinx.coroutines.core)
    implementation(libs.okhttp)
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.kotlin.test)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.okhttp.mockwebserver)
    testRuntimeOnly(libs.junit.platform.launcher)
}
