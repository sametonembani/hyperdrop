// Tests du hachage via Hasher (backend CNG natif si disponible, sinon
// package crypto Dart pur). Reference : package:crypto directement.
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter_test/flutter_test.dart';
import 'package:hyperdrop/core/crypto/sha256_stream.dart';

void main() {
  test('SHA-256 : vecteurs vides et abc (via Hasher)', () {
    expect(
        Hasher().close(),
        'e3b0c44298fc1c149afbf4c8996fb924'
        '27ae41e4649b934ca495991b7852b855');
    final h = Hasher()..add('abc'.codeUnits);
    expect(
        h.close(),
        'ba7816bf8f01cfea414140de5dae2223'
        'b00361a396177a9cb410ff61f20015ad');
  });

  test('SHA-256 : identique au backend Dart pur sur un gros flux fragmente',
      () {
    final data = Uint8List(3 << 20);
    for (var i = 0; i < data.length; i++) {
      data[i] = (i * 31 + 7) & 0xFF;
    }
    // Backend courant (natif si disponible), en deux fragments.
    final ha = Hasher()
      ..add(data.sublist(0, 1000000))
      ..add(data.sublist(1000000));
    final a = ha.close();
    // Reference Dart pur.
    final b = crypto.sha256.convert(data).toString();
    expect(a, b);
  });

  test('debit Hasher', () {
    final data = Uint8List(4 << 20);
    final sw = Stopwatch()..start();
    for (var i = 0; i < 16; i++) {
      final h = Hasher()..add(data);
      h.close();
    }
    final ms = sw.elapsedMilliseconds;
    print('HASHER: ${(64 / (ms / 1000)).toStringAsFixed(0)} Mo/s');
  });
}
