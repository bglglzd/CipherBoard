import org.gradle.api.artifacts.dsl.LockMode
import org.gradle.api.tasks.testing.Test

// Top-level build file where you can add configuration options common to all sub-projects/modules.

buildscript {
    val kotlinVersion = "2.3.21"
    repositories {
        mavenCentral()
        google()
    }
    dependencies {
        classpath("com.android.tools.build:gradle:8.13.2")
        classpath(kotlin("gradle-plugin", version = kotlinVersion))

        // NOTE: Do not place your application dependencies here; they belong
        // in the individual module build.gradle files
    }
}

allprojects {
    repositories {
        google()
        mavenCentral()
        maven { url = uri("https://jitpack.io") }
    }
}

// Robolectric 4.17 accesses these OpenJDK internals on JDK 17+.
// Limit the upstream-recommended openings to the three unit-test JVMs.
configure(listOf(project(":app"), project(":pairing"), project(":secure-storage"))) {
    tasks.withType<Test>().configureEach {
        jvmArgs(
            "--add-opens=java.base/java.lang=ALL-UNNAMED",
            "--add-opens=java.base/java.util=ALL-UNNAMED",
            "--add-opens=java.base/java.io=ALL-UNNAMED",
            "--add-opens=java.base/java.net=ALL-UNNAMED",
            "--add-opens=java.base/java.security=ALL-UNNAMED",
            "--add-opens=java.base/java.text=ALL-UNNAMED",
            "--add-opens=java.base/jdk.internal.access=ALL-UNNAMED",
            "--add-opens=java.desktop/java.awt.font=ALL-UNNAMED",
            "--add-opens=jdk.compiler/com.sun.tools.javac.api=ALL-UNNAMED",
        )
    }
}

// Robolectric normally downloads its android-all jars from Maven Central at test time with a
// single HTTP request and no retry. Maven Central throttles GitHub runners (HTTP 429), which made
// unit tests fail in CI. Resolve the jars through Gradle from Google's Maven Central mirror
// instead (retries, Gradle cache), check them against the SHA-256 pinned here, and run
// Robolectric offline. When upgrading Robolectric, take the versions from its DefaultSdkProvider
// and the checksums from Maven Central's .sha256 files; a missing jar fails tests naming the file.
val robolectricAndroidAllSha256 = mapOf(
    // API 28
    "9-robolectric-4913185-2-i7" to "dbb1c88987b54cef3132695a1b4d2f4851ba06286a6fa7d15772f98fd1f0cdf7",
    // API 34
    "14-robolectric-10818077-i7" to "3fdac2d463f431c6b8d83b9d0ca739e795de75fffedee648c6761bd4bd864701",
    // API 35
    "15-robolectric-13954326-i7" to "06c4c8602d6db7486266a982bc55834ed6dfebd62a0b88daca204139ecf142cb",
    // API 36, the default for tests without @Config(sdk)
    "16-robolectric-13921718-i7" to "16f1f751643d1d3d5592008846bbdfc1e57cff15e6ec303d26584de3b6ac25ec",
)
repositories {
    exclusiveContent {
        forRepository {
            maven {
                name = "MavenCentralGoogleMirror"
                url = uri("https://maven-central.storage-download.googleapis.com/maven2/")
            }
        }
        filter { includeModule("org.robolectric", "android-all-instrumented") }
    }
}
// One configuration per version: in a shared one, Gradle would keep only the highest version.
val robolectricAndroidAll = files(
    robolectricAndroidAllSha256.keys.map { version ->
        configurations.create("robolectricAndroidAll-$version") {
            isCanBeConsumed = false
            isTransitive = false
            dependencies.add(project.dependencies.create("org.robolectric:android-all-instrumented:$version"))
        }
    },
)
// One shared copy (about 640 MB) for every test JVM; offline mode needs the jars flat in one folder.
val robolectricJarDir = layout.buildDirectory.dir("robolectric-android-all")
val syncRobolectricAndroidAll = tasks.register<Sync>("syncRobolectricAndroidAll") {
    val expectedSha256 = robolectricAndroidAllSha256.mapKeys { (version, _) -> "android-all-instrumented-$version.jar" }
    val jarDir = robolectricJarDir
    from(robolectricAndroidAll)
    into(jarDir)
    doLast {
        val jars = jarDir.get().asFile.listFiles().orEmpty().associateBy { it.name }
        check(jars.keys == expectedSha256.keys) { "Robolectric jars ${jars.keys} != ${expectedSha256.keys}" }
        expectedSha256.forEach { (name, expected) ->
            val digest = java.security.MessageDigest.getInstance("SHA-256")
            jars.getValue(name).inputStream().use { input ->
                val buffer = ByteArray(1 shl 16)
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    digest.update(buffer, 0, read)
                }
            }
            val actual = digest.digest().joinToString("") { "%02x".format(it) }
            check(actual == expected) { "$name SHA-256 $actual, expected $expected" }
        }
    }
}
configure(listOf(project(":app"), project(":pairing"), project(":secure-storage"))) {
    tasks.withType<Test>().configureEach {
        dependsOn(syncRobolectricAndroidAll)
        inputs.files(robolectricAndroidAll).withPropertyName("robolectricAndroidAll")
        systemProperty("robolectric.offline", "true")
        systemProperty("robolectric.dependency.dir", robolectricJarDir.get().asFile.absolutePath)
    }
}

// Lock the external dependency graph that can be packaged into any application variant. Build
// plugins are already pinned above and the Rust workspaces use committed Cargo.lock files.
project(":app") {
    val lockedApplicationConfigurations = buildSet {
        add("coreLibraryDesugaring")
        listOf("debug", "debugNoMinify", "nouserlib", "release", "runTests").forEach { variant ->
            add("${variant}AnnotationProcessorClasspath")
            add("${variant}CompileClasspath")
            add("${variant}RuntimeClasspath")
            add("${variant}UnitTestAnnotationProcessorClasspath")
            add("${variant}UnitTestCompileClasspath")
            add("${variant}UnitTestRuntimeClasspath")
        }
        add("debugAndroidTestAnnotationProcessorClasspath")
        add("debugAndroidTestCompileClasspath")
        add("debugAndroidTestRuntimeClasspath")
    }
    dependencyLocking {
        lockMode.set(LockMode.STRICT)
    }
    configurations.configureEach {
        if (name in lockedApplicationConfigurations) {
            resolutionStrategy.activateDependencyLocking()
        }
    }
    tasks.register("resolveApplicationDependencyLocks") {
        group = "build setup"
        description = "Resolves every packageable app graph; run with --write-locks after reviewed updates."
        notCompatibleWithConfigurationCache("dependency lock maintenance resolves configurations explicitly")
        doLast {
            check(gradle.startParameter.isWriteDependencyLocks) {
                "resolveApplicationDependencyLocks must be run with --write-locks"
            }
            lockedApplicationConfigurations.sorted().forEach { configurationName ->
                configurations.getByName(configurationName).incoming.resolutionResult.allComponents
            }
        }
    }
}
