import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'digest_native.dart' if (dart.library.io) 'digest_native.dart';

/// Hachage SHA-256 en flux (RAM constante).
///
/// Backend : CNG natif Windows (BCryptHashData, AES-NI class hardware,
/// centaines de Mo/s) quand disponible, sinon package crypto (Dart pur,
/// ~40 Mo/s). L'API est identique pour les deux.
///
/// Utilise pour les digests de bandes : on hache pendant la lecture/ecriture,
/// jamais le fichier entier en memoire.
class Hasher {
  Hasher() {
    if (DigestNative.available) {
      _native = DigestNative.sha256();
    } else {
      _sink = sha256.startChunkedConversion(_OutSink(_store));
    }
  }

  final List<Digest> _store = [];
  ByteConversionSink? _sink;
  DigestNative? _native;

  void add(List<int> chunk) {
    final n = _native;
    if (n != null) {
      n.update(chunk);
    } else {
      _sink!.add(chunk);
    }
  }

  /// Termine le hachage et retourne l'empreinte hexadecimale.
  String close() {
    final n = _native;
    if (n != null) {
      return n.finishHex();
    }
    _sink!.close();
    return _store.single.toString();
  }
}

/// Sink minimal qui retient le dernier Digest produit.
class _OutSink implements Sink<Digest> {
  _OutSink(this._store);
  final List<Digest> _store;

  @override
  void add(Digest data) => _store.add(data);

  @override
  void close() {}
}

/// Hache une plage de descripteur de fichier en streaming.
String hashRange(RandomAccessFile raf, int offset, int length,
    {int bufferSize = 1 << 20}) {
  final h = Hasher();
  final buf = Uint8List(bufferSize);
  var remaining = length;
  raf.setPositionSync(offset);
  while (remaining > 0) {
    final n = raf.readIntoSync(buf, 0, remaining.clamp(0, buf.length));
    if (n <= 0) break;
    h.add(buf.sublist(0, n));
    remaining -= n;
  }
  return h.close();
}

/// Hache un fichier entier en streaming depuis le disque.
String hashFileStreaming(String path, {int bufferSize = 1 << 20}) {
  final raf = File(path).openSync();
  try {
    return hashRange(raf, 0, raf.lengthSync(), bufferSize: bufferSize);
  } finally {
    raf.closeSync();
  }
}
