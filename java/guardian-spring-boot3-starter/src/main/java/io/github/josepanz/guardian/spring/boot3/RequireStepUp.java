package io.github.josepanz.guardian.spring.boot3;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Exige un nivel de autenticación mínimo y/o una autenticación reciente (RFC 9470). Si el token no
 * alcanza, la respuesta es 401 con {@code WWW-Authenticate: Bearer
 * error="insufficient_user_authentication"}.
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.METHOD, ElementType.TYPE})
public @interface RequireStepUp {

  /**
   * {@code acr} mínimo, p. ej. {@code urn:guardian:acr:2}.
   *
   * @return acr o vacío para no exigirlo
   */
  String acr() default "";

  /**
   * Antigüedad máxima de la autenticación en segundos.
   *
   * @return segundos o {@code -1} para no exigirla
   */
  long maxAge() default -1;
}
