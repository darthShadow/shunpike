import java.util.zip.ZipFile
import org.gradle.api.artifacts.transform.InputArtifact
import org.gradle.api.artifacts.transform.TransformAction
import org.gradle.api.artifacts.transform.TransformOutputs
import org.gradle.api.artifacts.transform.TransformParameters
import org.gradle.api.tasks.testing.logging.TestExceptionFormat

// Run with `./gradlew test`, on JDK 21 or newer: Robolectric needs it for API 36. gradle/verification-metadata.xml
// holds the checksum of every download. After a version change, delete it and write it again from an empty cache, so
// that it covers all that a fresh machine downloads:
// `GRADLE_USER_HOME=$(mktemp -d) ./gradlew --write-verification-metadata sha256 build`.
plugins {
    id("org.jetbrains.kotlin.jvm") version "2.5.0"
}

// The glue is compiled where it lives, so the tests run the very files that an app builds.
kotlin.sourceSets.main {
    kotlin.srcDir("../android")
}

// Robolectric's Android jars for the API levels the tests run on: the lowest the glue supports and a current one.
// Gradle fetches them, so their checksums are verified, and Robolectric reads them from disk instead of downloading.
// Each level needs its own configuration, because one configuration keeps only the newest version of a module.
val android24 = configurations.create("android24")
val android36 = configurations.create("android36")

// Some of Robolectric's dependencies are Android archives, and the JVM reads only the classes.jar inside each.
abstract class AarClasses : TransformAction<TransformParameters.None> {
    @get:InputArtifact
    abstract val archive: Provider<FileSystemLocation>

    override fun transform(outputs: TransformOutputs) {
        val aar = archive.get().asFile
        ZipFile(aar).use { zip ->
            zip.getInputStream(zip.getEntry("classes.jar")).use { classes ->
                outputs.file("${aar.nameWithoutExtension}.jar").outputStream().use { classes.copyTo(it) }
            }
        }
    }
}

listOf(configurations.testCompileClasspath, configurations.testRuntimeClasspath).forEach { classpath ->
    classpath.configure {
        attributes.attribute(ArtifactTypeDefinition.ARTIFACT_TYPE_ATTRIBUTE, ArtifactTypeDefinition.JAR_TYPE)
    }
}

dependencies {
    registerTransform(AarClasses::class) {
        from.attribute(ArtifactTypeDefinition.ARTIFACT_TYPE_ATTRIBUTE, "aar")
        to.attribute(ArtifactTypeDefinition.ARTIFACT_TYPE_ATTRIBUTE, ArtifactTypeDefinition.JAR_TYPE)
    }

    android24("org.robolectric:android-all-instrumented:7.0.0_r1-robolectric-r1-i7")
    android36("org.robolectric:android-all-instrumented:16-robolectric-13921718-2-i7")

    testImplementation("org.robolectric:robolectric:4.18.1")
    testImplementation("junit:junit:4.13.2")

    // The sources compile against the plain Android jar: the classes of an instrumented one name Robolectric types that
    // the glue's classpath lacks. The tests need it when they run too, because Robolectric reads the Android classes
    // that a shadow names outside its sandbox.
    val androidApi = "org.robolectric:android-all:16-robolectric-13921718-2"
    compileOnly(androidApi)
    testImplementation(androidApi)
}

val robolectricJars = tasks.register<Sync>("robolectricJars") {
    from(android24, android36)
    into(layout.buildDirectory.dir("robolectric"))
}

tasks.test {
    dependsOn(robolectricJars)
    systemProperty("robolectric.offline", "true")
    systemProperty("robolectric.dependency.dir", layout.buildDirectory.dir("robolectric").get().asFile.path)
    maxHeapSize = "1g"
    // Robolectric reaches the JDK's file descriptors through these two packages: the flags that
    // https://robolectric.org/getting-started/ lists for Java 17 and newer, of which only these are needed here.
    jvmArgs("--add-opens=java.base/java.io=ALL-UNNAMED", "--add-opens=java.base/jdk.internal.access=ALL-UNNAMED")
    testLogging {
        events("failed")
        exceptionFormat = TestExceptionFormat.FULL
    }
}
