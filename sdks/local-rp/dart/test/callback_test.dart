// The callback side of the browser flow (D8): the IDP sends the browser to
// the callback URL with a form POST that carries `encrypted_token`. GET with
// `?encrypted_token=` is still read, for one release.
import 'dart:io';

import 'package:linkkeys_local_rp/linkkeys_local_rp.dart';
import 'package:test/test.dart';

Future<CallbackRequest?> _serve(
  Future<HttpClientRequest> Function(HttpClient, Uri) send,
) async {
  final http = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  // The server side keeps its error as a value, so it is not unhandled
  // while the client side finishes.
  final result = http.first.then<Object?>((req) async {
    try {
      return await readCallbackRequest(req);
    } catch (e) {
      return e;
    } finally {
      req.response.statusCode = 204;
      await req.response.close();
    }
  });
  final client = HttpClient();
  try {
    final req = await send(
      client,
      Uri.parse('http://127.0.0.1:${http.port}/auth/callback'),
    );
    await (await req.close()).drain<void>();
  } on IOException {
    // the server may close a too-large request early
  }
  client.close();
  final r = await result;
  await http.close();
  if (r is Exception) throw r;
  return r as CallbackRequest?;
}

void main() {
  test('encryptedTokenFromForm reads the field', () {
    expect(encryptedTokenFromForm('encrypted_token=abc-_123'), 'abc-_123');
    expect(encryptedTokenFromForm('a=1&encrypted_token=x%2Dy'), 'x-y');
    expect(encryptedTokenFromForm('other=1'), isNull);
    expect(encryptedTokenFromForm('encrypted_token='), isNull);
  });

  test('a form POST callback is read from the body', () async {
    final r = await _serve((c, u) async {
      final req = await c.postUrl(u);
      req.headers.contentType = ContentType(
        'application',
        'x-www-form-urlencoded',
      );
      req.write('encrypted_token=tok_en-1');
      return req;
    });
    expect(r!.encryptedToken, 'tok_en-1');
    expect(r.arrivedUrl, endsWith('/auth/callback'));
    expect(Uri.parse(r.arrivedUrl).query, isEmpty);
  });

  test('a GET callback (previous release) is read from the query', () async {
    final r = await _serve(
      (c, u) => c.getUrl(u.replace(query: 'encrypted_token=tok_en-2')),
    );
    expect(r!.encryptedToken, 'tok_en-2');
  });

  test('a POST of another content type carries no token', () async {
    final r = await _serve((c, u) async {
      final req = await c.postUrl(u);
      req.headers.contentType = ContentType.json;
      req.write('{"encrypted_token":"x"}');
      return req;
    });
    expect(r, isNull);
  });

  test('a too-large POST body is refused', () async {
    await expectLater(
      _serve((c, u) async {
        final req = await c.postUrl(u);
        req.headers.contentType = ContentType(
          'application',
          'x-www-form-urlencoded',
        );
        req.write('encrypted_token=${'a' * (maxCallbackBodyBytes + 1)}');
        return req;
      }),
      throwsA(isA<SdkException>()),
    );
  });
}
