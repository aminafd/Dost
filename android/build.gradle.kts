buildscript {
    dependencies {
        // AGP 9.1 built-in Kotlin defaults to KGP 2.2.10, but a transitive
        // kotlin-stdlib 2.4.21 (metadata 2.4.0) is on the classpath and a
        // 2.2 compiler can only read metadata up to 2.3.0. Pin KGP to match.
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.4.21")
    }
}

plugins {
    id("com.android.application") version "9.1.0" apply false
}
