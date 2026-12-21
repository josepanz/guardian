// Lógica PURA (sin Flutter) del cliente móvil: se compila y se prueba en la CI con `dart analyze` y `dart test`.
// La usa `flutter_login.dart.txt` para decidir cuándo renovar el access token y cómo reaccionar a un 401.

/// Lo que guardian pide en un 401 `insufficient_user_authentication` (RFC 9470).
class StepUpChallenge {
  const StepUpChallenge({this.acrValues, this.maxAge});

  /// `acr_values` que hay que pedir al reautenticar (por ejemplo `urn:guardian:acr:2`).
  final String? acrValues;

  /// Antigüedad máxima de la autenticación, en segundos.
  final int? maxAge;
}

final RegExp _param = RegExp(r'([A-Za-z_][A-Za-z0-9_-]*)="((?:[^"\\]|\\.)*)"');

/// Devuelve el desafío si el header `WWW-Authenticate` es un `Bearer` con
/// `error="insufficient_user_authentication"`; si no, `null` (otro 401: renovar o cerrar sesión).
StepUpChallenge? parseStepUp(String? wwwAuthenticate) {
  if (wwwAuthenticate == null) return null;
  final header = wwwAuthenticate.trim();
  if (!header.toLowerCase().startsWith('bearer ')) return null;
  final params = <String, String>{
    for (final m in _param.allMatches(header)) m.group(1)!.toLowerCase(): m.group(2)!.replaceAll(r'\"', '"'),
  };
  if (params['error'] != 'insufficient_user_authentication') return null;
  final maxAge = int.tryParse(params['max_age'] ?? '');
  return StepUpChallenge(
    acrValues: params['acr_values'],
    maxAge: maxAge != null && maxAge >= 0 ? maxAge : null,
  );
}

/// `true` si hay que renovar el access token antes de usarlo: vence dentro de [skew] (por el reloj
/// del dispositivo, que puede estar corrido) o no hay fecha de vencimiento conocida.
bool needsRefresh(DateTime? expiresAt, DateTime now, {Duration skew = const Duration(seconds: 60)}) {
  if (expiresAt == null) return true;
  return !now.isBefore(expiresAt.subtract(skew));
}

/// Un `invalid_grant` al renovar significa refresh vencido, revocado o REUSADO (guardian revoca toda la
/// familia): no se reintenta, se borra la sesión local y se pide login.
bool mustLogOut(String? oauthError) => oauthError == 'invalid_grant';
