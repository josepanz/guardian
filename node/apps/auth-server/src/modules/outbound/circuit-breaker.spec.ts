import { CircuitBreaker } from "./circuit-breaker";

describe("CircuitBreaker", () => {
  it("se abre tras N fallos, rechaza durante el enfriamiento y prueba una sola llamada", () => {
    const b = new CircuitBreaker(2, 1000);
    expect(b.tryAcquire(0)).toBe(true);
    b.recordFailure(0);
    expect(b.tryAcquire(0)).toBe(true);
    b.recordFailure(0);
    expect(b.isOpen).toBe(true);
    expect(b.tryAcquire(500)).toBe(false);
    expect(b.tryAcquire(1000)).toBe(true); // semiabierto: una prueba
    expect(b.tryAcquire(1001)).toBe(false); // la segunda espera el resultado de la primera
    b.recordFailure(1001);
    expect(b.tryAcquire(1500)).toBe(false); // se reabrió
    expect(b.tryAcquire(2001)).toBe(true);
    b.recordSuccess();
    expect(b.isOpen).toBe(false);
    expect(b.tryAcquire(2002)).toBe(true);
  });
});
