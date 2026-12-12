import {
  remoteVerifierKey,
  signRemoteVerifierRequestWithNonce,
  signRemoteVerifierResponseWithNonce,
  verifyRemoteVerifierRequest,
  verifyRemoteVerifierResponse,
  type RemoteVerifierCall,
} from "../src/remote-verifier.js";
import { hex, num, rec, runVectors, str, toHexStr } from "./support/vectors.js";

function call(x: unknown): RemoteVerifierCall {
  const c = rec(x);
  return { method: str(c.method), target: str(c.target), host: str(c.host) };
}

runVectors("remote-verifier.json", {
  "rv-direction-key": (i) => ({
    key_hex: toHexStr(remoteVerifierKey(hex(i.shared_hex), str(i.direction))),
  }),
  "rv-sign-request": (i) => {
    const s = signRemoteVerifierRequestWithNonce(
      { shared: hex(i.shared_hex), call: call(i.call), body: hex(i.body_hex), ts: Number(i.ts) },
      hex(i.nonce_hex),
    );
    return {
      nonce: s.nonce,
      canonical: s.canonical,
      signature: s.signature,
      authorization: s.authorization,
    };
  },
  "rv-verify-request": (i) => {
    const v = verifyRemoteVerifierRequest({
      shared: hex(i.shared_hex),
      call: call(i.call),
      contentType: str(i.content_type),
      body: hex(i.body_hex),
      authorization: str(i.authorization),
      now: num(i.now),
      skewSeconds: num(i.skew),
    });
    return { valid: true, kid: v.kid, nonce: v.nonce };
  },
  "rv-sign-response": (i) => {
    const s = signRemoteVerifierResponseWithNonce(
      {
        shared: hex(i.shared_hex),
        call: call(i.call),
        contentType: str(i.content_type),
        body: hex(i.body_hex),
        requestNonce: str(i.request_nonce),
        ts: Number(i.ts),
      },
      hex(i.nonce_hex),
    );
    return {
      nonce: s.nonce,
      canonical: s.canonical,
      signature: s.signature,
      authorization: s.authorization,
      request_nonce_header: s.requestNonceHeader,
    };
  },
  "rv-verify-response": (i) => {
    const res = rec(i.response);
    const v = verifyRemoteVerifierResponse({
      shared: hex(i.shared_hex),
      call: call(i.call),
      requestNonce: str(i.request_nonce),
      authorization: str(res.authorization),
      echoedNonce: str(res.request_nonce_header),
      contentType: str(res.content_type),
      body: hex(res.body_hex),
      now: num(i.now),
      skewSeconds: num(i.skew),
    });
    return { valid: true, kid: v.kid, nonce: v.nonce };
  },
});
