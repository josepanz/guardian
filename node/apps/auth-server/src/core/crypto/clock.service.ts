// Reloj inyectable (datetime.md regla 2): la lógica de dominio no llama a `Date.now()`; los tests
// reemplazan este provider con un reloj fijo.
import { Injectable } from "@nestjs/common";

@Injectable()
export class ClockService {
  /** Segundos Unix. */
  nowSeconds(): number {
    return Math.floor(this.nowMs() / 1000);
  }

  nowDate(): Date {
    return new Date(this.nowMs());
  }

  protected nowMs(): number {
    return Date.now();
  }
}
