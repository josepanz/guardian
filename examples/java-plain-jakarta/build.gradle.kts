plugins {
    application
}

group = "com.example"
version = "0.0.1"

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

repositories {
    // Los artefactos de guardian salen de `./gradlew publishToMavenLocal` (o de GitHub Packages, ver docs/install-java.md).
    mavenLocal()
    mavenCentral()
}

dependencies {
    implementation("io.github.josepanz.guardian:guardian-servlet-jakarta:0.0.0-SNAPSHOT")
    implementation("org.eclipse.jetty:jetty-servlet:11.0.24")
    compileOnly("jakarta.servlet:jakarta.servlet-api:5.0.0")
}

application {
    mainClass.set("com.example.plain.JakartaServerMain")
}
