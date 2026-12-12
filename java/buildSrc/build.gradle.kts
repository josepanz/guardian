plugins {
    `kotlin-dsl`
}

repositories {
    gradlePluginPortal()
    mavenCentral()
}

dependencies {
    // Spotless 7.x: Gradle corre sobre JDK >= 17 (toolchains auto-provisionados con foojay).
    implementation("com.diffplug.spotless:spotless-plugin-gradle:8.12.0")
}
