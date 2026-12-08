import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// HKDF (RFC 5869) implemente au-dessus de HMAC-SHA256 (package `crypto`).
/// Utilise pour deriver les cles de session a partir de la chaine de
/// Diffie-Hellman et du secret d'appairage (PIN / QR).

const int hkdfHashLen = 32;

/// HKDF-Extract : HMAC(salt, ikm).
Uint8List hkdfExtract(Uint8List salt, Uint8List ikm) {
  final effectiveSalt = salt.isEmpty ? Uint8List(hkdfHashLen) : salt;
  final h = Hmac(sha256, effectiveSalt);
  return Uint8List.fromList(h.convert(ikm).bytes);
}

/// HKDF-Expand : etire la PRK vers [length] octets.
Uint8List hkdfExpand(Uint8List prk, List<int> info, int length) {
  final out = <int>[];
  var t = <int>[];
  var counter = 1;
  while (out.length < length) {
    final input = <int>[...t, ...info, counter];
    final h = Hmac(sha256, prk);
    t = h.convert(input).bytes;
    out.addAll(t);
    counter++;
  }
  return Uint8List.fromList(out.sublist(0, length));
}

/// HKDF complet : extract puis expand.
Uint8List hkdf(Uint8List ikm, Uint8List salt, List<int> info, int length) {
  final prk = hkdfExtract(salt, ikm);
  return hkdfExpand(prk, info, length);
}

/// Concatene plusieurs listes d'octets en un seul Uint8List.
Uint8List concatBytes(List<List<int>> parts) {
  final total = parts.fold<int>(0, (n, p) => n + p.length);
  final out = Uint8List(total);
  var i = 0;
  for (final p in parts) {
    out.setRange(i, i + p.length, p);
    i += p.length;
  }
  return out;
}
