plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
}

fun Project.sentinelProp(name: String): String =
    (findProperty(name)?.toString() ?: System.getenv(name) ?: "").trim()

val releaseStorePath = project.sentinelProp("SENTINEL_KEYSTORE_PATH")
val releaseStorePassword = project.sentinelProp("SENTINEL_KEYSTORE_PASSWORD")
val releaseKeyAlias = project.sentinelProp("SENTINEL_KEY_ALIAS")
val releaseKeyPassword = project.sentinelProp("SENTINEL_KEY_PASSWORD")
val allowLegacyOtaSigning = project.sentinelProp("SENTINEL_ALLOW_LEGACY_OTA_SIGNING").equals("true", ignoreCase = true)
val hasReleaseSigning = releaseStorePath.isNotEmpty() &&
    releaseStorePassword.isNotEmpty() &&
    releaseKeyAlias.isNotEmpty() &&
    releaseKeyPassword.isNotEmpty()

android {
    namespace = "com.lanwan.sentinel"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.lanwan.sentinel"
        minSdk = 26
        targetSdk = 36
        versionCode = 25
        versionName = "4.0.0-apex-2027"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        vectorDrawables {
            useSupportLibrary = true
        }
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(releaseStorePath)
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            signingConfig = when {
                hasReleaseSigning -> signingConfigs.getByName("release")
                allowLegacyOtaSigning -> signingConfigs.getByName("debug")
                else -> null
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
            excludes += "/META-INF/INDEX.LIST"
            excludes += "/META-INF/io.netty.versions.properties"
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2026.06.01")
    implementation(composeBom)
    androidTestImplementation(composeBom)

    implementation("androidx.core:core-ktx:1.18.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.10.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.10.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.10.0")
    implementation("androidx.lifecycle:lifecycle-process:2.10.0")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.fragment:fragment-ktx:1.9.1")
    implementation("androidx.webkit:webkit:1.18.0")
    implementation("androidx.biometric:biometric:1.1.0")

    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.animation:animation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")

    // Modern maintained JSch fork supporting PQ mlkem768x25519, Ed25519, rsa-sha2-256/512 for Cisco/MikroTik/OpenWrt/Linux SSH
    implementation("com.github.mwiede:jsch:2.28.9")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.2")
    debugImplementation("androidx.compose.ui:ui-tooling")
}

tasks.configureEach {
    if (name == "preReleaseBuild" || name == "assembleRelease" || name == "bundleRelease" || name == "packageRelease") {
        doFirst {
            if (!hasReleaseSigning && !allowLegacyOtaSigning) {
                throw GradleException(
                    "Release signing credentials are not configured. Set SENTINEL_KEYSTORE_PATH, " +
                        "SENTINEL_KEYSTORE_PASSWORD, SENTINEL_KEY_ALIAS, and SENTINEL_KEY_PASSWORD " +
                        "(via Gradle properties or environment variables), or explicitly pass " +
                        "-PSENTINEL_ALLOW_LEGACY_OTA_SIGNING=true for legacy OTA-compatible debug keystore signing."
                )
            }
        }
    }
}
