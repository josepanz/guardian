// Configuración común en el convention plugin `guardian.java-library` (buildSrc); aquí solo el bundle de Maven Central.

// Bundle para el Central Portal de Sonatype: zip del staging de todos los módulos (con firmas y checksums).
// Uso: ./gradlew centralBundle -Pversion=X.Y.Z (con SIGNING_KEY y SIGNING_PASSWORD en el entorno).
val centralStagingDir = layout.buildDirectory.dir("central-staging")
tasks.register<Zip>("centralBundle") {
    group = "publishing"
    description = "Zip para subir a Maven Central (Central Portal): requiere SIGNING_KEY."
    dependsOn(subprojects.map { "${it.path}:publishAllPublicationsToCentralStagingRepository" })
    from(centralStagingDir)
    archiveFileName.set("central-bundle.zip")
    destinationDirectory.set(layout.buildDirectory.dir("central-bundle"))
    doFirst {
        require(providers.environmentVariable("SIGNING_KEY").isPresent) {
            "centralBundle exige SIGNING_KEY: Maven Central rechaza artefactos sin firmar."
        }
    }
}
