plugins {
    id("guardian.java-library")
}

guardian {
    release.set(8)
    matrixJdk18.set(false) // JDK 18: sin matriz propia en la línea javax / Boot 2
    description.set("Filtro de guardian para javax.servlet (Java 8+, Spring Boot 2.x, Tomcat 9).")
}

dependencies {
    api(project(":guardian-core"))
    // La API del contenedor nunca es transitiva: la aporta Tomcat/Jetty del consumidor.
    compileOnly("javax.servlet:javax.servlet-api:4.0.1")

    testImplementation("javax.servlet:javax.servlet-api:4.0.1")
    testImplementation("org.eclipse.jetty:jetty-servlet:9.4.56.v20240826")
}
