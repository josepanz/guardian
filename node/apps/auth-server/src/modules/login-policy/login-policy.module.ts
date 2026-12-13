import { Global, Module } from "@nestjs/common";
import { LoginPolicyService } from "./login-policy.service";

@Global()
@Module({ providers: [LoginPolicyService], exports: [LoginPolicyService] })
export class LoginPolicyModule {}
