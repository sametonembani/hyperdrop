import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

/// SHA-256 via CNG (bcrypt.dll) : hachage MATERIEL, centaines de Mo/s —
/// contre ~40 Mo/s pour le package crypto en Dart pur.
///
/// Utilisation :
///   final h = DigestNative.sha256();
///   h.update(chunk);        // autant de fois que necessaire
///   final hex = h.finishHex();
///
/// Les handles sont synchrones et tres rapides : pas de plomberie asynchrone.
class DigestNative {
  DigestNative._(this._hHash) {
    _hashData = _bcrypt!.lookupFunction<
        Int32 Function(
            Pointer<Uint8>, Pointer<Uint8>, Uint32, Uint32),
        int Function(Pointer<Uint8>, Pointer<Uint8>, int, int)>(
        'BCryptHashData');
    _finishHash = _bcrypt!.lookupFunction<
        Int32 Function(
            Pointer<Uint8>, Pointer<Uint8>, Uint32, Uint32),
        int Function(Pointer<Uint8>, Pointer<Uint8>, int, int)>(
            'BCryptFinishHash');
  }

  static DynamicLibrary? _bcrypt;
  static Pointer<Uint8>? _hAlg;
  static int _objectLength = 0;
  static bool? _available;

  /// Disponibilite du backend natif (Windows + CNG OK).
  static bool get available {
    if (_available != null) return _available!;
    try {
      _ensureAlg();
      _available = true;
    } catch (_) {
      _available = false;
    }
    return _available!;
  }

  static void _ensureAlg() {
    if (_hAlg != null) return;
    _bcrypt ??= DynamicLibrary.open('bcrypt.dll');
    final openAlg = _bcrypt!.lookupFunction<
        Int32 Function(
            Pointer<UintPtr>, Pointer<Utf16>, Pointer<Utf16>, Uint32),
        int Function(
            Pointer<UintPtr>, Pointer<Utf16>, Pointer<Utf16>, int)>(
        'BCryptOpenAlgorithmProvider');
    final getProp = _bcrypt!.lookupFunction<
        Int32 Function(Pointer<Uint8>, Pointer<Utf16>, Pointer<Uint8>,
            Uint32, Pointer<Uint32>, Uint32),
        int Function(Pointer<Uint8>, Pointer<Utf16>, Pointer<Uint8>, int,
            Pointer<Uint32>, int)>('BCryptGetProperty');
    final algName = 'SHA256'.toNativeUtf16();
    final objLenName = 'ObjectLength'.toNativeUtf16();
    final hAlgOut = calloc<UintPtr>();
    final lenOut = calloc<Uint32>();
    final cbOut = calloc<Uint32>();
    try {
      final st = openAlg(hAlgOut, algName, nullptr, 0);
      if (st != 0) {
        throw Exception('CNG SHA256 indisponible');
      }
      _hAlg = Pointer<Uint8>.fromAddress(hAlgOut.value);
      final stLen =
          getProp(_hAlg!, objLenName, lenOut.cast(), 4, cbOut, 0);
      if (stLen != 0) {
        throw Exception('CNG ObjectLength illisible');
      }
      _objectLength = lenOut.value;
    } finally {
      calloc
        ..free(algName)
        ..free(objLenName)
        ..free(hAlgOut)
        ..free(lenOut)
        ..free(cbOut);
    }
  }

  /// Cree un hash SHA-256 natif. Leve si CNG est indisponible.
  factory DigestNative.sha256() {
    _ensureAlg();
    final createHash = _bcrypt!.lookupFunction<
        Int32 Function(Pointer<Uint8>, Pointer<UintPtr>, Pointer<Uint8>,
            Uint32, Pointer<Uint8>, Uint32, Uint32),
        int Function(Pointer<Uint8>, Pointer<UintPtr>, Pointer<Uint8>, int,
            Pointer<Uint8>, int, int)>('BCryptCreateHash');
    final objBuf =
        _objectLength > 0 ? calloc<Uint8>(_objectLength) : nullptr;
    final hOut = calloc<UintPtr>();
    Pointer<Uint8> hHash;
    try {
      final st = createHash(
          _hAlg!, hOut, objBuf, _objectLength, nullptr.cast(), 0, 0);
      if (st != 0) {
        throw Exception('CNG CreateHash echoue (0x'
            '${st.toUnsigned(32).toRadixString(16)})');
      }
      hHash = Pointer<Uint8>.fromAddress(hOut.value);
    } finally {
      calloc.free(hOut);
      // L'objet de hash doit vivre tant que le handle existe : libere dans
      // finishHex.
      _pendingObject = objBuf;
    }
    return DigestNative._(hHash);
  }

  static Pointer<Uint8> _pendingObject = nullptr;

  late final int Function(Pointer<Uint8>, Pointer<Uint8>, int, int) _hashData;
  late final int Function(Pointer<Uint8>, Pointer<Uint8>, int, int)
      _finishHash;

  final Pointer<Uint8> _hHash;
  bool _done = false;

  /// Ajoute des octets au hachage courant.
  void update(List<int> chunk) {
    if (_done) {
      throw StateError('hash deja termine');
    }
    if (chunk.isEmpty) return;
    final ptr = calloc<Uint8>(chunk.length);
    ptr.asTypedList(chunk.length).setAll(0, chunk);
    final st = _hashData(_hHash, ptr, chunk.length, 0);
    calloc.free(ptr);
    if (st != 0) {
      throw Exception('CNG HashData echoue (0x'
          '${st.toUnsigned(32).toRadixString(16)})');
    }
  }

  /// Termine le hachage et retourne l'empreinte hexadecimale (64 car.).
  String finishHex() {
    if (_done) throw StateError('hash deja termine');
    _done = true;
    final digest = calloc<Uint8>(32);
    try {
      final st = _finishHash(_hHash, digest, 32, 0);
      if (st != 0) {
        throw Exception('CNG FinishHash echoue (0x'
            '${st.toUnsigned(32).toRadixString(16)})');
      }
      final bytes = digest.asTypedList(32);
      return bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    } finally {
      calloc.free(digest);
      if (_pendingObject.address != 0) {
        calloc.free(_pendingObject);
        _pendingObject = nullptr;
      }
      _destroy(_hHash);
    }
  }

  static void _destroy(Pointer<Uint8> hHash) {
    final destroy = _bcrypt!.lookupFunction<
        Int32 Function(Pointer<Uint8>), int Function(Pointer<Uint8>)>(
        'BCryptDestroyHash');
    destroy(hHash);
  }
}
