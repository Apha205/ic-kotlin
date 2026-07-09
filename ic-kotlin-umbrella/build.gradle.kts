// The umbrella "god-jar": zero sources, pure dependency aggregation.
plugins {
    alias(libs.plugins.kotlin.jvm)
}

dependencies {
    api(project(":ic-agent"))
    api(project(":ic-candid"))
    api(project(":ic-cbor"))
    api(project(":ic-crypto-bls12381"))
    api(project(":ic-crypto-vetkd"))
    api(project(":ic-crypto-certification"))
    api(project(":ic-android-adapters"))
}
