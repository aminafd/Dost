plugins {
    id("com.android.application")
}

android {
    namespace = "com.aminafd.dost"
    // GeckoView 162 + tor-android AAR metadata: minCompileSdk=37,
    // minCompileMinorSdk=2 (verified from the AARs themselves).
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }

    defaultConfig {
        applicationId = "com.aminafd.dost"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    testOptions {
        unitTests {
            // android.jar stubs (Log etc.) return defaults instead
            // of throwing "Stub!" in JVM unit tests.
            isReturnDefaultValues = true
        }
    }
    packaging {
        jniLibs {
            // Tor binary (libtor.so) must be extracted to exec it.
            useLegacyPackaging = true
        }
    }
}

dependencies {
    implementation("org.mozilla.geckoview:geckoview:162.0.20261204170453")
    implementation("info.guardianproject:tor-android:0.4.9.18.1")
    implementation("org.jetbrains.kotlin:kotlin-stdlib:2.2.10")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
