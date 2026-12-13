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
    // OkHttp no es transitivo: solo si querés GuardianOkHttpInterceptor.
    implementation("com.squareup.okhttp3:okhttp:3.14.9")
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

// Solo guardian-core, sin auth-server: GKD-1, JWT, GAK-1, GRS-1 y JWS híbrido post-cuántico.
tasks.register<JavaExec>("runCore") {
    classpath = sourceSets["main"].runtimeClasspath
    mainClass.set("com.example.plain.CoreOnlyMain")
}

// Servicio que verifica api_key, basic y grs1 en el auth-server (GUARDIAN_VALIDATOR_ID/SECRET).
tasks.register<JavaExec>("runRemote") {
    classpath = sourceSets["main"].runtimeClasspath
    mainClass.set("com.example.plain.RemoteServerMain")
}

// Cliente M2M con API key (GUARDIAN_API_KEY) o firma GRS-1 (GUARDIAN_GRS1_KID y _SEED_HEX).
tasks.register<JavaExec>("runM2m") {
    classpath = sourceSets["main"].runtimeClasspath
    mainClass.set("com.example.plain.M2mClientMain")
}
