plugins {
    application
}

group = "com.example"
version = "0.0.1"

java {
    sourceCompatibility = JavaVersion.VERSION_1_8
    targetCompatibility = JavaVersion.VERSION_1_8
}

repositories {
    // Los artefactos de guardian salen de `./gradlew publishToMavenLocal` (o de GitHub Packages, ver docs/install-java.md).
    mavenLocal()
    mavenCentral()
}

dependencies {
    implementation("io.github.josepanz.guardian:guardian-servlet-javax:0.0.0-SNAPSHOT")
    implementation("io.github.josepanz.guardian:guardian-client:0.0.0-SNAPSHOT")
    implementation("org.eclipse.jetty:jetty-servlet:9.4.56.v20240826")
    compileOnly("javax.servlet:javax.servlet-api:4.0.1")
}

application {
    mainClass.set("com.example.plain.ServerMain")
}

// Segundo main: cliente que obtiene un token con client_credentials y llama al servidor.
tasks.register<JavaExec>("runClient") {
    classpath = sourceSets["main"].runtimeClasspath
    mainClass.set("com.example.plain.ClientMain")
}
