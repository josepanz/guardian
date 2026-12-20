"""Servidor mínimo con http.server (sin framework): GET /orders y POST /orders/refund."""
from http.server import BaseHTTPRequestHandler, HTTPServer

from guardian_verifier import AuthError, Verifier, require_acr, require_permission

verifier = Verifier()


class Handler(BaseHTTPRequestHandler):
    def _handle(self) -> None:
        try:
            header = self.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                raise AuthError(401, 'Bearer realm="api"')
            claims = verifier.verify(header[7:])
            if self.command == "GET" and self.path == "/orders":
                require_permission(claims, "orders:read")
                self._send(200, b'{"ok":true}')
            elif self.command == "POST" and self.path == "/orders/refund":
                require_permission(claims, "orders:refund")
                require_acr(claims, "urn:guardian:acr:2", 300)  # acción crítica: MFA y autenticación reciente
                self._send(204)
            else:
                self._send(404)
        except AuthError as e:
            self._send(e.status, headers={"WWW-Authenticate": e.www_authenticate or 'Bearer realm="api"'})
        except OSError:
            self._send(503)  # JWKS inaccesible: falla cerrado

    do_GET = do_POST = _handle

    def _send(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 4200), Handler).serve_forever()
