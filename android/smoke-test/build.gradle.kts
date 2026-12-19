plugins {
    alias(libs.plugins.android.application)
    // Pulls the Kotlin Gradle plugin at the version the AAR was built with
    // (libs.versions.toml `kotlin`) onto AGP's built-in Kotlin: otherwise the
    // test compiles with AGP's older Kotlin and cannot read the AAR's metadata.
    alias(libs.plugins.kotlin.serialization)
}

val repoRoot: File = rootDir.parentFile.parentFile

// The one version: the Cargo workspace's.
val sdkVersion: String = Regex("""(?m)^version = "([^"]+)"""")
    .find(repoRoot.resolve("Cargo.toml").readText())
    ?.groupValues?.get(1)
    ?: error("no version in Cargo.toml")

android {
    namespace = "org.tunaos.tuta.smoke"
    compileSdk = 37

    defaultConfig {
        applicationId = "org.tunaos.tuta.smoke"
        minSdk = 24
        targetSdk = 37
        versionCode = 1
        versionName = sdkVersion
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation("org.tunaos.tuta:tuta-sdk-android:$sdkVersion")

    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.junit)
}
