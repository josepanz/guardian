package io.github.josepanz.guardian.spring.boot3;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Restringe el handler (o todos los de la clase) a los clientes M2M indicados ({@code clientId}).
 * La anotación del método REEMPLAZA a la de la clase (no se suman). Fallo cerrado: sin valores
 * ({@code @GuardianAllowedClients({})}) nadie pasa, y un valor vacío es un error de configuración
 * que también rechaza. En {@code enforce} responde 403 genérico; en {@code shadow} registra y deja
 * pasar. Solo una identidad de máquina ({@code sub == client_id}) puede estar en la lista.
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.METHOD, ElementType.TYPE})
public @interface GuardianAllowedClients {

  /**
   * Ids de cliente permitidos.
   *
   * @return lista; vacía = nadie
   */
  String[] value() default {};
}
