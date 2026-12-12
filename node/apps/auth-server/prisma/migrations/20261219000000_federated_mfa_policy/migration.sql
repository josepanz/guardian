-- CreateEnum
CREATE TYPE "federated_mfa_policy" AS ENUM ('trust_idp_amr', 'require_local_mfa');

-- AlterTable
ALTER TABLE "identity_source" ADD COLUMN     "federated_mfa_policy" "federated_mfa_policy" NOT NULL DEFAULT 'require_local_mfa';
