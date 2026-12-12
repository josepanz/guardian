plugins {
    `kotlin-dsl`
}

repositories {
    gradlePluginPortal()
    mavenCentral()
}

dependencies {
    // Spotless 6.x corre sobre JDK 8 (el daemon de Gradle 8.14 aún admite Java 8).
    implementation("com.diffplug.spotless:spotless-plugin-gradle:6.13.0")
}
