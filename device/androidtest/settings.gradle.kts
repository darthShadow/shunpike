// JVM tests of the Android glue in ../android, run on Robolectric. No Android SDK and no Android Gradle plugin: the
// glue compiles against Robolectric's Android jar. This folder stands beside the glue, because an app builds every
// Kotlin file under it.
pluginManagement {
    repositories {
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        mavenCentral()
        // Robolectric's androidx.test dependencies are published here alone.
        google()
    }
}

rootProject.name = "shunpike-android-glue-test"
