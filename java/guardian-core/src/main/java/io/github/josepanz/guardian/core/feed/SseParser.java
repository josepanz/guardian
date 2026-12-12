package io.github.josepanz.guardian.core.feed;

import java.util.ArrayList;
import java.util.List;

/**
 * Parser incremental de Server-Sent Events por líneas (state machine): acumula {@code event},
 * {@code id} y {@code data} y entrega el evento al ver la línea vacía. Las líneas que empiezan con
 * {@code :} (latidos y comentarios) se ignoran. Sin dependencias ni I/O.
 */
public final class SseParser {

  /** Evento SSE completo. */
  public static final class Event {
    private final String event;
    private final String data;
    private final String id;

    Event(String event, String data, String id) {
      this.event = event;
      this.data = data;
      this.id = id;
    }

    /**
     * Tipo de evento.
     *
     * @return {@code event} o {@code message} si no se indicó
     */
    public String event() {
      return event;
    }

    /**
     * Datos.
     *
     * @return líneas {@code data} unidas por LF
     */
    public String data() {
      return data;
    }

    /**
     * Identificador.
     *
     * @return {@code id} o {@code null}
     */
    public String id() {
      return id;
    }
  }

  private String event = "message";
  private String id;
  private final List<String> data = new ArrayList<String>();

  /**
   * Procesa una línea (sin su terminador).
   *
   * @param line línea recibida
   * @return el evento completo si la línea cierra uno; si no, {@code null}
   */
  public Event line(String line) {
    if (line.isEmpty()) {
      Event out = null;
      if (!data.isEmpty() || !"message".equals(event)) {
        out = new Event(event, String.join("\n", data), id);
      }
      event = "message";
      id = null;
      data.clear();
      return out;
    }
    if (line.charAt(0) == ':') {
      return null;
    }
    int colon = line.indexOf(':');
    String field = colon < 0 ? line : line.substring(0, colon);
    String value = colon < 0 ? "" : line.substring(colon + 1);
    if (value.startsWith(" ")) {
      value = value.substring(1);
    }
    if ("event".equals(field)) {
      event = value;
    } else if ("data".equals(field)) {
      data.add(value);
    } else if ("id".equals(field)) {
      id = value;
    }
    return null;
  }
}
