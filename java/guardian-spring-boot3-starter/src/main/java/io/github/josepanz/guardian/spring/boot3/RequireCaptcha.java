package io.github.josepanz.guardian.spring.boot3;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Exige un token de captcha válido (canjeado por {@code siteverify}) antes de ejecutar el handler.
 * El token llega en el header configurado ({@code guardian.captcha.header}).
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.METHOD, ElementType.TYPE})
public @interface RequireCaptcha {

  /**
   * Acción a la que está ligado el token.
   *
   * @return acción o vacío para no exigirla
   */
  String action() default "";

  /**
   * Qué hacer en este handler si el servidor de captcha no responde.
   *
   * @return {@code closed}, {@code open} o vacío para usar {@code guardian.captcha.fail-mode}
   */
  String failMode() default "";
}
