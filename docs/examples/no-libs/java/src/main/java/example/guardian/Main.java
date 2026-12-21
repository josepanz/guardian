package example.guardian;

import com.nimbusds.jwt.JWTClaimsSet;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;

/** Servidor mínimo (com.sun.net.httpserver) que protege GET /orders y POST /orders/refund. */
public final class Main {
  public static void main(String[] args) throws Exception {
    AccessTokenVerifier verifier = new AccessTokenVerifier();
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 4200), 0);
    server.createContext("/", ex -> {
      int status = 404;
      byte[] body = new byte[0];
      try {
        String header = ex.getRequestHeaders().getFirst("Authorization");
        if (header == null || !header.startsWith("Bearer ")) {
          throw new AccessTokenVerifier.AuthException(401, "Bearer realm=\"api\"");
        }
        JWTClaimsSet claims = verifier.verify(header.substring(7));
        String path = ex.getRequestURI().getPath();
        if (path.equals("/orders") && ex.getRequestMethod().equals("GET")) {
          AccessTokenVerifier.requirePermission(claims, "orders:read");
          status = 200;
          body = ("{\"subject\":\"" + claims.getSubject().replaceAll("[^A-Za-z0-9_.@-]", "") + "\"}").getBytes();
        } else if (path.equals("/orders/refund") && ex.getRequestMethod().equals("POST")) {
          AccessTokenVerifier.requirePermission(claims, "orders:refund");
          AccessTokenVerifier.requireAcr(claims, "urn:guardian:acr:2", 300L); // acción crítica
          status = 204;
        }
      } catch (AccessTokenVerifier.AuthException e) {
        status = e.status;
        if (e.wwwAuthenticate != null) ex.getResponseHeaders().add("WWW-Authenticate", e.wwwAuthenticate);
      }
      ex.sendResponseHeaders(status, status == 204 || body.length == 0 ? -1 : body.length);
      if (body.length > 0) ex.getResponseBody().write(body);
      ex.close();
    });
    server.start();
  }
}
