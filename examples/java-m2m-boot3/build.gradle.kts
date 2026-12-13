plugins {
    java
    id("org.springframework.boot") version "3.4.1"
    id("io.spring.dependency-management") version "1.1.7"
}

group = "com.example"
version = "0.0.1"

java {
    sourceCompatibility = JavaVersion.VERSION_17
}

repositories {
    // Los artefactos de guardian salen de `./gradlew publishToMavenLocal` (o de GitHub Packages, ver docs/install-java.md).
    mavenLocal()
    mavenCentral()
}

dependencies {
    // El starter expone el servicio (verificación de credenciales); el cliente consume a otros servicios.
    implementation("io.github.josepanz.guardian:guardian-spring-boot3-starter:0.0.0-SNAPSHOT")
    implementation("io.github.josepanz.guardian:guardian-client:0.0.0-SNAPSHOT")
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("org.springframework.boot:spring-boot-starter-security")
}
