// Standalone consumer app for the built tuta-sdk-android AAR / Maven repo:
// runs on an Android emulator in CI without pulling in :tuta-sdk-android's
// Rust/NDK build tasks.
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

val mavenRepo: File = providers.gradleProperty("tutaMavenRepo")
    .orNull
    ?.let(::File)
    ?: file("build/maven")

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        maven {
            url = mavenRepo.toURI()
        }
        google()
        mavenCentral()
    }
    versionCatalogs {
        create("libs") {
            from(files("../gradle/libs.versions.toml"))
        }
    }
}

rootProject.name = "tuta-sdk-smoke-test"
