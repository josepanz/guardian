// Build del repo Java: Gradle Kotlin DSL multi-módulo.
// Publica artefactos Maven estándar; el consumidor elige Maven o Gradle.
plugins {
    // Auto-provisioning de JDKs para toolchains (se guardan en ~/.gradle/jdks).
    id("org.gradle.toolchains.foojay-resolver-convention") version "0.9.0"
}

rootProject.name = "guardian-java"

include(
    "guardian-core",
    "guardian-servlet-javax",
    // TODO(toolchain): requiere JDK 11 por toolchain. El auto-provisioning (foojay) no puede correr desde un
    // daemon JDK 8: foojay 1.x exige JVM 17 y 0.9.x recibe "error code: 1010" al listar vendors. Habilitar al
    // correr Gradle con JDK >= 17 o con un JDK 11 ya instalado, y descomentar.
    // "guardian-servlet-jakarta",
    "guardian-client",
    "guardian-spring-boot2-starter",
    // TODO(toolchain): requiere JDK 17 por toolchain (mismo motivo que arriba).
    // "guardian-spring-boot3-starter",
)
