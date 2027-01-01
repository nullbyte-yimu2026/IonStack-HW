plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "org.lsposed.lsprivilege"
    compileSdk = 34

    defaultConfig {
        applicationId = "org.lsposed.lsprivilege"
        minSdk = 28
        // targetSdk 28 on purpose: keeps the legacy `untrusted_app` domain,
        // which may exec files from its own data dir (LD_PRELOAD cve.so +
        // the exp64 stage). targetSdk >= 29 lands in untrusted_app_29 where
        // W^X denies execute on app_data_file and the exploit cannot start.
        targetSdk = 28
        versionCode = 2
        versionName = "0.1.1"
    }

    lint {
        abortOnError = false
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
    }

    sourceSets {
        getByName("main") {
            // Filled by prepareDeviceAssets; keep the dir referenced even when empty.
            assets.srcDir("src/main/assets")
        }
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.09.02")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.activity:activity-compose:1.9.2")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.6")
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
}

/*
 * prepareDeviceAssets: copy the exploit binaries built by the repo Makefile
 * into the APK assets. Run first:
 *
 *   make PROJECT=NOH-AN01-192            (repo root)
 *
 * Then assemble the APK; the task fails with a readable message when the
 * Makefile products are missing. External artifacts (KernelSU module .ko,
 * libksud.so, su_priv) are NOT bundled: drop them into /sdcard/IonRoot/ on
 * the device and the app imports them at run time, so module updates do not
 * require rebuilding the APK.
 */
val exploitBinDir = rootProject.projectDir.resolve("../build/NOH-AN01-192/bin")
val assetsDir = projectDir.resolve("src/main/assets")

val prepareDeviceAssets by tasks.registering {
    inputs.dir(exploitBinDir)
    outputs.dir(assetsDir)
    doLast {
        val preload = exploitBinDir.resolve("cve-2026-43499")
        if (!preload.isFile) {
            throw GradleException(
                "missing $preload - run `make PROJECT=NOH-AN01-192` in the repo root first"
            )
        }
        assetsDir.mkdirs()
        preload.copyTo(assetsDir.resolve("cve.so"), overwrite = true)
        // hu is optional (acceptance uses the root_cmd channel); warn only.
        val hu = exploitBinDir.resolve("hu")
        if (hu.isFile) {
            hu.copyTo(assetsDir.resolve("hu"), overwrite = true)
        } else {
            println("warning: $hu missing (run `make PROJECT=NOH-AN01-192 hu`); skipping")
        }
        println("device assets staged in $assetsDir")
    }
}

tasks.matching { it.name.startsWith("merge") && it.name.endsWith("Assets") }.configureEach {
    dependsOn(prepareDeviceAssets)
}
