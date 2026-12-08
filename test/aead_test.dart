// Tests du backend AEAD : vecteur NIST AES-256-GCM, interop entre le
// backend natif Windows (CNG) et l'implementation Dart pure du package
// cryptography, et rejet d'un tag corrompu.
import 'dart:convert' show utf8;
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as c;
import 'package:flutter_test/flutter_test.dart';
import 'package:hyperdrop/core/crypto/aead.dart';
import 'package:hyperdrop/core/crypto/noise_session.dart';

Uint8List _hex(String s) => Uint8List.fromList([
      for (var i = 0; i + 1 < s.length; i += 2) int.parse(s.substring(i, i + 2), radix: 16)
    ]);

/// AesGcm du package cryptography (implementation Dart pure de reference),
/// enveloppee dans le meme contrat que AeadCipher.
class DartAesGcm {
  DartAesGcm(this.key) : _algo = c.AesGcm.with256bits();

  final Uint8List key;
  final c.AesGcm _algo;

  Future<Uint8List> seal(Uint8List nonce, Uint8List plain) async {
    final box = await _algo.encrypt(plain,
        secretKey: c.SecretKey(key), nonce: nonce);
    return Uint8List.fromList([...box.cipherText, ...box.mac.bytes]);
  }

  Future<Uint8List> open(Uint8List nonce, Uint8List box) async {
    final ct = box.sublist(0, box.length - 16);
    final tag = box.sublist(box.length - 16);
    return Uint8List.fromList(await _algo.decrypt(
      c.SecretBox(ct, nonce: nonce, mac: c.Mac(tag)),
      secretKey: c.SecretKey(key),
    ));
  }
}

void main() {
  // Vecteur NIST SP 800-38D, GCM Test Case 14 (AES-256).
  test('AES-256-GCM : vecteur NIST test case 14', () async {
    final key = _hex('00000000000000000000000000000000'
        '00000000000000000000000000000000');
    final nonce = _hex('000000000000000000000000');
    final plain = _hex('00000000000000000000000000000000');
    final cipherHex = 'cea7403d4d606b6e074ec5d3baf39d18';
    final tagHex = 'd0d1c8a799996bf0265b98b5d48ab919';

    final aead = AeadCipher.forKey(key);
    final sealed = await aead.seal(nonce, plain);
    expect(sealed.sublist(0, 16), _hex(cipherHex), reason: 'ciphertext NIST');
    expect(sealed.sublist(16), _hex(tagHex), reason: 'tag NIST');

    final opened = await aead.open(nonce, sealed);
    expect(opened, plain);
  });

  test('interop natif <-> Dart pur (aller-retour croise)', () async {
    if (!Platform.isWindows) return; // interop uniquement ou CNG existe
    final key = Uint8List.fromList(
        [for (var i = 0; i < 32; i++) (i * 7 + 3) & 0xFF]);
    final nonce = Uint8List.fromList(
        [for (var i = 0; i < 12; i++) (i * 11) & 0xFF]);
    final plain = Uint8List.fromList(utf8.encode('Bonjour Hyperdrop ! ' * 100));

    final native = AeadCipher.forKey(key);
    final dart = DartAesGcm(key);

    // native -> Dart pur
    final sealedNative = await native.seal(nonce, plain);
    expect(await dart.open(nonce, sealedNative), plain);

    // Dart pur -> native
    final sealedDart = await dart.seal(nonce, plain);
    expect(await native.open(nonce, sealedDart), plain);
  });

  test('tag corrompu : rejet avec NoiseException', () async {
    final key = Uint8List(32);
    final nonce = Uint8List(12);
    final aead = AeadCipher.forKey(key);
    final sealed = await aead.seal(nonce, Uint8List.fromList([1, 2, 3]));
    sealed[sealed.length - 1] ^= 0xFF; // corromp le tag
    await expectLater(aead.open(nonce, sealed), throwsA(isA<NoiseException>()));
  });

  test('debit AEAD natif', () async {
    if (!Platform.isWindows) return;
    final data = Uint8List(4 << 20);
    final aead = AeadCipher.forKey(Uint8List(32));
    final nonce = Uint8List(12);
    final sw = Stopwatch()..start();
    for (var i = 0; i < 16; i++) {
      await aead.seal(nonce, data);
    }
    final ms = sw.elapsedMilliseconds;
    print(
        'AEAD natif AES-256-GCM: ${(64 / (ms / 1000)).toStringAsFixed(0)} Mo/s');
  });
}
