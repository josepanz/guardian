// Build del repo Java: Gradle Kotlin DSL multi-módulo.
// Publica artefactos Maven estándar; el consumidor elige Maven o Gradle.
plugins {
    // Auto-provisioning de JDKs para toolchains (se guardan en ~/.gradle/jdks).
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
}

rootProject.name = "guardian-java"

include(
    "guardian-core",
    "guardian-servlet-javax",
    "guardian-servlet-jakarta",
    "guardian-client",
    "guardian-spring-boot2-starter",
    "guardian-spring-boot3-starter",
)
