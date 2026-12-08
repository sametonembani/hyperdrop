import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as c;

import 'aead_android.dart';
import 'aead_windows.dart';
import 'noise_session.dart';

/// AEAD du canal chiffre : AES-256-GCM quand un backend natif materiel est
/// disponible (AES-NI : plusieurs Go/s), sinon ChaCha20-Poly1305 Dart pur.
///
/// Contrat identique pour tous les backends :
///   - seal(nonce, plaintext)  -> ciphertext + tag(16) concatenes ;
///   - open(nonce, ciphertext+tag) -> plaintext (NoiseException si tag
///     invalide : trame corrompue ou cle differente).
/// Le nonce fait 12 octets, la cle 32 octets : conformes aux deux algos.
///
/// NB : le derive des cles (HKDF) est inchange ; seul le chiffrement de
/// trame change. Les deux extremites utilisent le meme backend decide par
/// la plateforme, pas de negociation necessaire.
abstract class AeadCipher {
  AeadCipher();

  factory AeadCipher.forKey(Uint8List key) {
    if (Platform.isWindows) return AeadWindows(key);
    if (Platform.isAndroid) return AeadAndroid(key);
    return AeadDart(key);
  }

  /// Chiffre [plaintext] avec [nonce] (12 octets) -> ciphertext+tag.
  Future<Uint8List> seal(Uint8List nonce, Uint8List plaintext);

  /// Dechiffre [box] (ciphertext+tag) avec [nonce] -> plaintext.
  Future<Uint8List> open(Uint8List nonce, Uint8List box);
}

/// Repli multiplateforme : ChaCha20-Poly1305 (package cryptography, Dart pur).
/// Lent (~14 Mo/s en JIT) mais correct partout.
class AeadDart extends AeadCipher {
  AeadDart(this._key) {
    _algo = c.Chacha20.poly1305Aead();
    _secret = c.SecretKey(_key);
  }

  final Uint8List _key;
  late final c.Chacha20 _algo;
  late final c.SecretKey _secret;

  @override
  Future<Uint8List> seal(Uint8List nonce, Uint8List plaintext) async {
    final box = await _algo.encrypt(plaintext,
        secretKey: _secret, nonce: nonce);
    return Uint8List.fromList([...box.cipherText, ...box.mac.bytes]);
  }

  @override
  Future<Uint8List> open(Uint8List nonce, Uint8List box) async {
    if (box.length < 16) throw NoiseException('trame trop courte');
    final ct = box.sublist(0, box.length - 16);
    final tag = box.sublist(box.length - 16);
    return Uint8List.fromList(await _algo.decrypt(
      c.SecretBox(ct, nonce: nonce, mac: c.Mac(tag)),
      secretKey: _secret,
    ));
  }
}

// Reexports pratiques pour les implementations de plateforme.
typedef AeadNoiseException = NoiseException;
