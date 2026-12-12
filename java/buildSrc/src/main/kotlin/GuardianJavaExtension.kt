import org.gradle.api.provider.Property

/**
 * Extensión `guardian { release = N }`: nivel de bytecode (--release) por módulo.
 * Patrón: extension object del convention plugin, para que cada módulo declare solo lo que varía.
 */
abstract class GuardianJavaExtension {
    abstract val release: Property<Int>
    abstract val description: Property<String>
}
