// Registro de tipos de desafío. Patrón: registry de plugins — agregar un tipo es registrar un
// `ChallengeKind`; la escalera de riesgo y la API no conocen los tipos concretos.
import { Injectable } from "@nestjs/common";
import type { ChallengeKind, LocalKindId } from "../captcha.types";
import { arithmeticKind } from "./arithmetic.kind";
import { powKind } from "./pow.kind";
import { riddleKind } from "./riddle.kind";
import { sliderKind } from "./slider.kind";

@Injectable()
export class ChallengeKindRegistry {
  private readonly kinds = new Map<LocalKindId, ChallengeKind>();

  constructor() {
    for (const kind of [powKind, arithmeticKind, riddleKind, sliderKind]) this.register(kind);
  }

  register(kind: ChallengeKind): void {
    this.kinds.set(kind.id, kind);
  }

  get(id: LocalKindId): ChallengeKind | undefined {
    return this.kinds.get(id);
  }
}
