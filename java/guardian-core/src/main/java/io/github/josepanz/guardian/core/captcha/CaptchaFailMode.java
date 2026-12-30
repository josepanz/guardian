package io.github.josepanz.guardian.core.captcha;

/** Qué hacer cuando {@code siteverify} no responde (error de red, 5xx o timeout). */
public enum CaptchaFailMode {
  /** Default: no pasa nada ({@code UPSTREAM_UNAVAILABLE}). */
  CLOSED,
  /** Pasa sin verificar. Un token ausente o rechazado se rechaza igual. */
  OPEN
}
