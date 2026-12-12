import { checkOrigin, issueCsrfTokenWithRand, verifyCsrfToken } from "../src/csrf.js";
import { corsHeaders, serializeCookie, type CookieKind } from "../src/cookies.js";
import { KeyRing } from "../src/gkd.js";
import { verifyAccessTokenStrict, type PublicJwk } from "../src/jwt.js";
import { MemoryRefreshStore, refreshTokenHash, rotateRefreshToken } from "../src/refresh.js";
import {
  arr,
  hex,
  keyRingFor,
  num,
  optStr,
  rec,
  runVectors,
  settle,
  str,
} from "./support/vectors.js";

const ringFor = (rootHex: string, version: number): KeyRing =>
  KeyRing.fromRootHex(rootHex, { [String(version)]: "active" });

runVectors("tokens.json", {
  "refresh-hash": (i) => ({
    hash: refreshTokenHash(
      ringFor(str(i["root_hex"]), num(i["version"])),
      num(i["version"]),
      str(i["token"]),
    ),
  }),
  "refresh-sequence": async (i) => {
    const version = num(i["version"]);
    const ring = ringFor(str(i["root_hex"]), version);
    const store = new MemoryRefreshStore();
    for (const entry of arr(i["initial"])) {
      const [token, family, created] = arr(entry);
      await store.insert(refreshTokenHash(ring, version, str(token)), {
        family: str(family),
        createdAt: num(created),
        lastUsedAt: num(created),
      });
    }
    const results: unknown[] = [];
    for (const e of arr(i["events"])) {
      const ev = rec(e);
      results.push(
        await settle(() =>
          rotateRefreshToken({
            ring,
            version,
            store,
            token: str(ev["token"]),
            nextToken: str(ev["next_token"]),
            now: num(ev["now"]),
            absoluteTtl: num(i["absolute_ttl"]),
            idleTtl: num(i["idle_ttl"]),
          }),
        ),
      );
    }
    return { results };
  },
  "csrf-issue": (i) => ({
    token: issueCsrfTokenWithRand(
      ringFor(str(i["root_hex"]), num(i["version"])),
      num(i["version"]),
      str(i["sid"]),
      hex(i["rand_hex"]),
    ),
  }),
  "csrf-verify": (i) => {
    const versions = rec(i["versions"]);
    verifyCsrfToken(
      keyRingFor(str(i["root_hex"]), versions),
      Object.keys(versions).map(Number),
      str(i["token"]),
      str(i["sid"]),
    );
    return { valid: true };
  },
  "csrf-origin": (i) => {
    checkOrigin({
      origin: optStr(i["origin"]),
      allowedOrigins: arr(i["allowed_origins"]).map(str),
      secFetchSite: optStr(i["sec_fetch_site"]),
    });
    return { allowed: true };
  },
  cookie: (i) => {
    const sameSite = optStr(i["same_site"]);
    return {
      set_cookie: serializeCookie({
        kind: str(i["kind"]) as CookieKind,
        value: str(i["value"]),
        maxAge: num(i["max_age"]),
        ...(sameSite === undefined ? {} : { sameSite }),
      }),
    };
  },
  cors: (i) => ({ headers: corsHeaders(optStr(i["origin"]), arr(i["allowed_origins"]).map(str)) }),
  "jwt-verify": (i) => {
    const r = verifyAccessTokenStrict({
      token: str(i["token"]),
      jwks: arr(i["jwks"]).map((k) => rec(k) as unknown as PublicJwk),
      issuer: str(i["issuer"]),
      audience: str(i["audience"]),
      now: num(i["now"]),
      leeway: num(i["leeway"]),
    });
    return { valid: true, sub: r.sub, jti: r.jti };
  },
});
