plugins {
    id("guardian.java-library")
}

guardian {
    release.set(8)
    matrixJdk18.set(false) // JDK 18: sin matriz propia en la línea javax / Boot 2
    description.set("Starter de Spring Boot 2.7 para guardian (Java 8+).")
}

val boot = "2.7.18"

dependencies {
    api(project(":guardian-core"))
    api(project(":guardian-servlet-javax"))

    // Spring es compileOnly: lo aporta la aplicación consumidora, nunca llega transitivo.
    compileOnly(platform("org.springframework.boot:spring-boot-dependencies:$boot"))
    compileOnly("org.springframework.boot:spring-boot-autoconfigure")
    compileOnly("org.springframework.boot:spring-boot")
    compileOnly("org.springframework:spring-webmvc")
    compileOnly("org.springframework.security:spring-security-config")
    compileOnly("org.springframework.security:spring-security-web")
    compileOnly("javax.servlet:javax.servlet-api")

    testImplementation(platform("org.springframework.boot:spring-boot-dependencies:$boot"))
    testImplementation("org.springframework.boot:spring-boot-starter-web")
    testImplementation("org.springframework.boot:spring-boot-starter-security")
    testImplementation("org.springframework.boot:spring-boot-starter-test")
}
