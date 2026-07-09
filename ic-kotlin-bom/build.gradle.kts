plugins {
    `java-platform`
}

dependencies {
    constraints {
        api(project(":ic-agent"))
        api(project(":ic-candid"))
        api(project(":ic-cbor"))
        api(project(":ic-crypto-bls12381"))
        api(project(":ic-crypto-vetkd"))
        api(project(":ic-crypto-certification"))
        api(project(":ic-android-adapters"))
        api(project(":ic-kotlin"))
    }
}
