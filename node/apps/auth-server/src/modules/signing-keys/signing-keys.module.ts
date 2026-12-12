import { Module } from "@nestjs/common";
import { ScheduleModule } from "@nestjs/schedule";
import { PrismaSigningKeyRepository } from "./prisma-signing-key.repository";
import { SigningKeyRepository } from "./signing-key.repository";
import { SigningKeyRotationScheduler } from "./signing-key-rotation.scheduler";
import { SigningKeysService } from "./signing-keys.service";

@Module({
  imports: [ScheduleModule.forRoot()],
  providers: [
    { provide: SigningKeyRepository, useClass: PrismaSigningKeyRepository },
    SigningKeysService,
    SigningKeyRotationScheduler,
  ],
  exports: [SigningKeysService, SigningKeyRepository],
})
export class SigningKeysModule {}
