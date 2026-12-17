import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// The app ships with the same version as the rest of RDP Gate: the
// `version = "x.y.z"` line under [workspace.package] in the workspace Cargo.toml.
val cargoVersion: List<Int> = run {
    val toml = rootProject.file("../Cargo.toml").readText()
    val section = toml.substringAfter("[workspace.package]", missingDelimiterValue = "").substringBefore("\n[")
    val match = Regex("^\\s*version\\s*=\\s*\"(\\d+)\\.(\\d+)\\.(\\d+)\"", RegexOption.MULTILINE).find(section)
        ?: throw GradleException("Couldn't find version = \"x.y.z\" under [workspace.package] in ../Cargo.toml")
    match.groupValues.drop(1).map { it.toInt() }
}
val (versionMajor, versionMinor, versionPatch) = cargoVersion

// Release signing comes from the environment (CI secrets). Without all four
// variables the release APK is built unsigned.
val releaseKeystore: String? = providers.environmentVariable("RDPGATE_ANDROID_KEYSTORE").orNull
val releaseKeystorePassword: String? = providers.environmentVariable("RDPGATE_ANDROID_KEYSTORE_PASSWORD").orNull
val releaseKeyAlias: String? = providers.environmentVariable("RDPGATE_ANDROID_KEY_ALIAS").orNull
val releaseKeyPassword: String? = providers.environmentVariable("RDPGATE_ANDROID_KEY_PASSWORD").orNull
val hasReleaseKey = listOf(releaseKeystore, releaseKeystorePassword, releaseKeyAlias, releaseKeyPassword)
    .all { !it.isNullOrBlank() }

val nativeAbis = listOf("arm64-v8a", "armeabi-v7a", "x86_64")

android {
    namespace = "com.rdpgate.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.rdpgate.android"
        minSdk = 26
        targetSdk = 35
        versionCode = versionMajor * 10000 + versionMinor * 100 + versionPatch
        versionName = "$versionMajor.$versionMinor.$versionPatch"

        ndk {
            abiFilters += nativeAbis
        }
    }

    signingConfigs {
        if (hasReleaseKey) {
            create("release") {
                storeFile = file(releaseKeystore!!)
                storePassword = releaseKeystorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (hasReleaseKey) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

// A release APK without the Rust library would install fine and then fail on
// first launch, so refuse to build one. (Debug builds may skip the library to
// work on the UI; the app then says the library is missing.)
val checkNativeLibs = tasks.register("checkNativeLibs") {
    val jniLibs = layout.projectDirectory.dir("src/main/jniLibs").asFile
    val abis = nativeAbis.toList()
    doLast {
        val missing = abis.filter { !File(jniLibs, "$it/librdpgate_android.so").isFile }
        if (missing.isNotEmpty()) {
            throw GradleException(
                "librdpgate_android.so is missing for ${missing.joinToString()} in app/src/main/jniLibs. " +
                    "Build crates/rdpgate-android with cargo-ndk first."
            )
        }
    }
}
tasks.configureEach {
    if (name == "preReleaseBuild") dependsOn(checkNativeLibs)
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.12.01")
    implementation(composeBom)

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-compose:1.9.3")
    // Fingerprint, face or screen lock to open a remembered sign-in (DeviceUnlock.kt).
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.fragment:fragment-ktx:1.8.5")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.8.7")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
}
