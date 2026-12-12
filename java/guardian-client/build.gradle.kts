plugins {
    id("guardian.java-library")
}

guardian {
    release.set(8)
    description.set("Cliente saliente de guardian: estrategias de autenticación, token manager y firma GRS-1.")
}

dependencies {
    api(project(":guardian-core"))
    // OkHttp es opcional: el interceptor solo se carga si el consumidor ya usa OkHttp.
    // 3.14.x es Java puro y compatible con Java 8 (la línea 4.x exige Kotlin en el classpath).
    compileOnly("com.squareup.okhttp3:okhttp:3.14.9")

    testImplementation("com.squareup.okhttp3:okhttp:3.14.9")
}
