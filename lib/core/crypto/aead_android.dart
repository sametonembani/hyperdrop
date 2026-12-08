import 'dart:typed_data';

import 'package:flutter/services.dart';

import 'aead.dart';
import 'noise_session.dart' show NoiseException;

/// AES-256-GCM materiel sous Android : javax.crypto (AES-NI via conscrypt),
/// appele par un MethodChannel declare dans MainActivity.kt.
///
/// Le format est identique au backend Windows et au repli Dart :
/// ciphertext + tag(16) concatenes, nonce 12 octets, cle 32 octets.
class AeadAndroid extends AeadCipher {
  AeadAndroid(this._key);

  final Uint8List _key;
  static const MethodChannel _channel = MethodChannel('hyperdrop/crypto');

  Future<List<int>?> _call(String method, Uint8List nonce, Uint8List data) =>
      _channel.invokeMethod<List<int>>(method, {
        'key': _key,
        'nonce': nonce,
        'data': data,
      });

  @override
  Future<Uint8List> seal(Uint8List nonce, Uint8List plaintext) async {
    try {
      final out = await _call('aeadSeal', nonce, plaintext);
      if (out == null) throw NoiseException('aeadSeal : reponse vide');
      return Uint8List.fromList(out);
    } on PlatformException catch (e) {
      throw NoiseException('aeadSeal : ${e.message ?? e.code}');
    }
  }

  @override
  Future<Uint8List> open(Uint8List nonce, Uint8List box) async {
    try {
      final out = await _call('aeadOpen', nonce, box);
      if (out == null) throw NoiseException('aeadOpen : reponse vide');
      return Uint8List.fromList(out);
    } on PlatformException catch (e) {
      // Tag invalide ou cle differente : trame corrompue.
      throw NoiseException('aeadOpen : ${e.message ?? e.code}');
    }
  }
}
