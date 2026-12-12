// Circuit breaker por destino. Patrón: state machine mínima (cerrado -> abierto -> semiabierto).
// Tras `failures` fallos consecutivos se abre durante `cooldownMs`: las llamadas fallan al
// instante (fallo cerrado, sin esperar un timeout). Vencido el enfriamiento deja pasar UNA
// llamada de prueba; si sale bien se cierra, si falla vuelve a abrirse. El reloj se inyecta.
export class CircuitBreaker {
  private consecutiveFailures = 0;
  private openUntil = 0;
  private probing = false;

  constructor(
    private readonly failures: number,
    private readonly cooldownMs: number,
  ) {}

  /** `false` si el circuito está abierto (o ya hay una prueba en curso). */
  tryAcquire(nowMs: number): boolean {
    if (this.consecutiveFailures < this.failures) return true;
    if (nowMs < this.openUntil || this.probing) return false;
    this.probing = true;
    return true;
  }

  recordSuccess(): void {
    this.consecutiveFailures = 0;
    this.probing = false;
  }

  recordFailure(nowMs: number): void {
    this.consecutiveFailures += 1;
    this.probing = false;
    if (this.consecutiveFailures >= this.failures) this.openUntil = nowMs + this.cooldownMs;
  }

  get isOpen(): boolean {
    return this.consecutiveFailures >= this.failures;
  }
}
