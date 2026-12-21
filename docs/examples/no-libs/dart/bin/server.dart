// Backend mínimo con shelf: GET /orders y POST /orders/refund protegidos con el verificador.
import 'dart:convert';
import 'dart:io';

import 'package:guardian_no_libs_example/verifier.dart';
import 'package:shelf/shelf.dart';
import 'package:shelf/shelf_io.dart' as io;

final _verifier = AccessTokenVerifier();

Middleware _authenticate() => (inner) => (request) async {
      final header = request.headers['authorization'] ?? '';
      try {
        if (!header.startsWith('Bearer ')) throw AuthException(401, 'Bearer realm="api"');
        final claims = await _verifier.verify(header.substring(7));
        return await inner(request.change(context: {'claims': claims}));
      } on AuthException catch (e) {
        return Response(e.status, headers: {if (e.wwwAuthenticate != null) 'www-authenticate': e.wwwAuthenticate!});
      } on IOException {
        return Response(503); // JWKS inaccesible: falla cerrado
      }
    };

Future<Response> _route(Request request) async {
  final claims = request.context['claims']! as Map<String, Object?>;
  try {
    if (request.method == 'GET' && request.url.path == 'orders') {
      requirePermission(claims, 'orders:read');
      return Response.ok(jsonEncode({'subject': claims['sub']}), headers: {'content-type': 'application/json'});
    }
    if (request.method == 'POST' && request.url.path == 'orders/refund') {
      requirePermission(claims, 'orders:refund');
      requireAcr(claims, 'urn:guardian:acr:2', maxAgeSeconds: 300); // acción crítica: MFA y autenticación reciente
      return Response(204);
    }
    return Response.notFound(null);
  } on AuthException catch (e) {
    return Response(e.status, headers: {if (e.wwwAuthenticate != null) 'www-authenticate': e.wwwAuthenticate!});
  }
}

Future<void> main() async {
  final handler = const Pipeline().addMiddleware(_authenticate()).addHandler(_route);
  await io.serve(handler, InternetAddress.loopbackIPv4, 4200);
}
