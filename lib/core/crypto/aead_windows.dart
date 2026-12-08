import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'aead.dart';
import 'noise_session.dart' show NoiseException;

/// AES-256-GCM via l'API CNG de Windows (bcrypt.dll) : chiffrement MATERIEL
/// (AES-NI), plusieurs Go/s — contre ~14 Mo/s pour ChaCha20-Poly1305 Dart pur.
///
/// Handle d'algorithme + cle crees UNE fois par instance ; chaque trame ne
/// coute alors qu'un appel BCryptEncrypt/BCryptDecrypt.
///
/// Structure BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO — definition EXACTE de
/// bcrypt.h (SDK 10.0.26100), x64 : sizeof = 88 (verifie). L'ordre reel est
/// pbNonce, pbAuthData, pbTag, pbMacContext, puis cbAAD(ULONG), cbData
/// (ULONGLONG), dwFlags. Toute deviation => STATUS_INVALID_PARAMETER.
final class _AuthInfo extends Struct {
  @Uint32()
  external int cbSize;
  @Uint32()
  external int dwInfoVersion;
  external Pointer<Uint8> pbNonce;
  @Uint32()
  external int cbNonce;
  external Pointer<Uint8> pbAuthData;
  @Uint32()
  external int cbAuthData;
  external Pointer<Uint8> pbTag;
  @Uint32()
  external int cbTag;
  external Pointer<Uint8> pbMacContext;
  @Uint32()
  external int cbMacContext;
  @Uint32()
  external int cbAAD;
  @Uint64()
  external int cbData;
  @Uint32()
  external int dwFlags;
}

typedef _OpenAlgNative = Int32 Function(Pointer<UintPtr>, Pointer<Utf16>,
    Pointer<Utf16>, Uint32);
typedef _OpenAlgDart = int Function(Pointer<UintPtr>, Pointer<Utf16>,
    Pointer<Utf16>, int);

typedef _SetPropNative = Int32 Function(
    Pointer<Uint8>, Pointer<Utf16>, Pointer<Uint8>, Uint32, Uint32);
typedef _SetPropDart = int Function(
    Pointer<Uint8>, Pointer<Utf16>, Pointer<Uint8>, int, int);

typedef _GenKeyNative = Int32 Function(Pointer<Uint8>, Pointer<UintPtr>,
    Pointer<Uint8>, Uint32, Pointer<Uint8>, Uint32, Uint32);
typedef _GenKeyDart = int Function(Pointer<Uint8>, Pointer<UintPtr>,
    Pointer<Uint8>, int, Pointer<Uint8>, int, int);

typedef _CryptNative = Int32 Function(
    Pointer<Uint8>,
    Pointer<Uint8>,
    Uint32,
    Pointer<Void>,
    Pointer<Uint8>,
    Uint32,
    Pointer<Uint8>,
    Uint32,
    Pointer<Uint32>,
    Uint32);
typedef _CryptDart = int Function(
    Pointer<Uint8>,
    Pointer<Uint8>,
    int,
    Pointer<Void>,
    Pointer<Uint8>,
    int,
    Pointer<Uint8>,
    int,
    Pointer<Uint32>,
    int);

typedef _GetPropNative = Int32 Function(Pointer<Uint8>, Pointer<Utf16>,
    Pointer<Uint8>, Uint32, Pointer<Uint32>, Uint32);
typedef _GetPropDart = int Function(Pointer<Uint8>, Pointer<Utf16>,
    Pointer<Uint8>, int, Pointer<Uint32>, int);

typedef _CloseNative = Int32 Function(Pointer<Uint8>, Uint32);
typedef _CloseDart = int Function(Pointer<Uint8>, int);

class AeadWindows extends AeadCipher {
  AeadWindows(this._key) {
    _init();
  }

  static final DynamicLibrary _bcrypt = DynamicLibrary.open('bcrypt.dll');

  /// Handle CNG (adresses : les handles Windows sont des ULONG_PTR).
  int _hAlg = 0;
  int _hKey = 0;
  Pointer<Uint8> _keyObject = nullptr;

  late final _OpenAlgDart _openAlg = _bcrypt
      .lookupFunction<_OpenAlgNative, _OpenAlgDart>(
          'BCryptOpenAlgorithmProvider');
  late final _SetPropDart _setProperty = _bcrypt
      .lookupFunction<_SetPropNative, _SetPropDart>('BCryptSetProperty');
  late final _GenKeyDart _genKey = _bcrypt
      .lookupFunction<_GenKeyNative, _GenKeyDart>(
          'BCryptGenerateSymmetricKey');
  late final _CryptDart _encrypt =
      _bcrypt.lookupFunction<_CryptNative, _CryptDart>('BCryptEncrypt');
  late final _CryptDart _decrypt =
      _bcrypt.lookupFunction<_CryptNative, _CryptDart>('BCryptDecrypt');
  late final _GetPropDart _getProperty = _bcrypt
      .lookupFunction<_GetPropNative, _GetPropDart>('BCryptGetProperty');
  late final _CloseDart _closeAlg = _bcrypt
      .lookupFunction<_CloseNative, _CloseDart>('BCryptCloseAlgorithmProvider');
  late final _CloseDart _destroyKey =
      _bcrypt.lookupFunction<_CloseNative, _CloseDart>('BCryptDestroyKey');

  final Uint8List _key;

  Pointer<Uint8> get _hAlgPtr => Pointer.fromAddress(_hAlg);
  Pointer<Uint8> get _hKeyPtr => Pointer.fromAddress(_hKey);

  void _init() {
    final algName = 'AES'.toNativeUtf16();
    final modeName = 'ChainingModeGCM'.toNativeUtf16();
    final propName = 'ChainingMode'.toNativeUtf16();
    final hAlgOut = calloc<UintPtr>();
    try {
      final st = _openAlg(hAlgOut, algName, nullptr, 0);
      if (st != 0) {
        throw NoiseException('CNG: ouverture AES impossible (0x'
            '${st.toUnsigned(32).toRadixString(16)})');
      }
      _hAlg = hAlgOut.value;
      final modePtr = 'ChainingModeGCM'.toNativeUtf16();
      final modeBytesLen = ('ChainingModeGCM'.length + 1) * 2;
      final stMode = _setProperty(
          _hAlgPtr, propName, modePtr.cast(), modeBytesLen, 0);
      calloc.free(modePtr);
      if (stMode != 0) {
        throw NoiseException('CNG: mode GCM refuse (0x'
            '${stMode.toUnsigned(32).toRadixString(16)})');
      }
      // Le provider primitif CNG exige un KEY OBJECT : sa taille est
      // lue via la propriete 'ObjectLength' de l'algorithme.
      final objLenProp = 'ObjectLength'.toNativeUtf16();
      final objLenPtr = calloc<Uint32>();
      final cbOut = calloc<Uint32>();
      final stLen = _getProperty(_hAlgPtr, objLenProp, objLenPtr.cast(),
          4, cbOut, 0);
      calloc.free(objLenProp);
      if (stLen != 0) {
        calloc
          ..free(objLenPtr)
          ..free(cbOut);
        throw NoiseException('CNG: ObjectLength illisible (0x'
            '${stLen.toUnsigned(32).toRadixString(16)})');
      }
      final objLen = objLenPtr.value;
      calloc
        ..free(objLenPtr)
        ..free(cbOut);
      _keyObject = objLen > 0 ? calloc<Uint8>(objLen) : nullptr;

      final keyPtr = calloc<Uint8>(_key.length);
      keyPtr.asTypedList(_key.length).setAll(0, _key);
      final hKeyOut = calloc<UintPtr>();
      final stKey = _genKey(_hAlgPtr, hKeyOut, _keyObject, objLen, keyPtr,
          _key.length, 0);
      calloc.free(keyPtr);
      if (stKey != 0) {
        throw NoiseException('CNG: cle AES-256 refusee (0x'
            '${stKey.toUnsigned(32).toRadixString(16)})');
      }
      _hKey = hKeyOut.value;
      calloc.free(hKeyOut);
    } finally {
      calloc.free(algName);
      calloc.free(modeName);
      calloc.free(propName);
      calloc.free(hAlgOut);
    }
  }

  /// Chiffre -> ciphertext+tag(16). (Natif, synchrone : AES-NI ~Go/s.)
  @override
  Future<Uint8List> seal(Uint8List nonce, Uint8List plaintext) async =>
      sealSync(nonce, plaintext);

  /// Dechiffre ciphertext+tag(16). NoiseException si tag invalide.
  @override
  Future<Uint8List> open(Uint8List nonce, Uint8List box) async =>
      openSync(nonce, box);

  Uint8List sealSync(Uint8List nonce, Uint8List plaintext) {
    final inPtr = calloc<Uint8>(plaintext.length);
    if (plaintext.isNotEmpty) {
      inPtr.asTypedList(plaintext.length).setAll(0, plaintext);
    }
    final outPtr = calloc<Uint8>(plaintext.length);
    final tagPtr = calloc<Uint8>(16);
    final noncePtr = calloc<Uint8>(12);
    noncePtr.asTypedList(12).setAll(0, nonce);
    final resultPtr = calloc<Uint32>();
    final auth = calloc<_AuthInfo>();
    auth.ref
      ..cbSize = 88
      ..dwInfoVersion = 1
      ..pbNonce = noncePtr
      ..cbNonce = 12
      ..pbAuthData = nullptr
      ..cbAuthData = 0
      ..pbTag = tagPtr
      ..cbTag = 16
      ..pbMacContext = nullptr
      ..cbMacContext = 0
      ..cbAAD = 0
      ..cbData = 0
      ..dwFlags = 0;
    final status = _encrypt(
        _hKeyPtr,
        plaintext.isEmpty ? nullptr.cast() : inPtr,
        plaintext.length,
        auth.cast<Void>(),
        nullptr,
        0,
        plaintext.isEmpty ? nullptr.cast() : outPtr,
        plaintext.length,
        resultPtr,
        0);
    final written = resultPtr.value;
    if (status != 0) {
      calloc
        ..free(resultPtr)
        ..free(auth)
        ..free(noncePtr)
        ..free(tagPtr)
        ..free(inPtr)
        ..free(outPtr);
      throw NoiseException('CNG: chiffrement echoue (0x'
          '${status.toUnsigned(32).toRadixString(16)})');
    }
    // COPIE AVANT liberation (sinon use-after-free : le tas peut recycler
    // les tampons et corrompre les octets de maniere aleatoire).
    final out = Uint8List(written + 16);
    if (written > 0) out.setRange(0, written, outPtr.asTypedList(written));
    out.setRange(written, written + 16, tagPtr.asTypedList(16));
    calloc
      ..free(resultPtr)
      ..free(auth)
      ..free(noncePtr)
      ..free(tagPtr)
      ..free(inPtr)
      ..free(outPtr);
    return out;
  }

  Uint8List openSync(Uint8List nonce, Uint8List box) {
    if (box.length < 16) throw NoiseException('trame trop courte');
    final ctLen = box.length - 16;
    final inPtr = calloc<Uint8>(ctLen);
    if (ctLen > 0) inPtr.asTypedList(ctLen).setAll(0, box.sublist(0, ctLen));
    final outPtr = calloc<Uint8>(ctLen);
    final tagPtr = calloc<Uint8>(16);
    tagPtr.asTypedList(16).setAll(0, box.sublist(ctLen));
    final noncePtr = calloc<Uint8>(12);
    noncePtr.asTypedList(12).setAll(0, nonce);
    final resultPtr = calloc<Uint32>();
    final auth = calloc<_AuthInfo>();
    auth.ref
      ..cbSize = 88
      ..dwInfoVersion = 1
      ..pbNonce = noncePtr
      ..cbNonce = 12
      ..pbAuthData = nullptr
      ..cbAuthData = 0
      ..pbTag = tagPtr
      ..cbTag = 16
      ..pbMacContext = nullptr
      ..cbMacContext = 0
      ..cbAAD = 0
      ..cbData = 0
      ..dwFlags = 0;
    final status = _decrypt(
        _hKeyPtr,
        ctLen == 0 ? nullptr.cast() : inPtr,
        ctLen,
        auth.cast<Void>(),
        nullptr,
        0,
        ctLen == 0 ? nullptr.cast() : outPtr,
        ctLen,
        resultPtr,
        0);
    final written = resultPtr.value;
    if (status != 0) {
      calloc
        ..free(resultPtr)
        ..free(auth)
        ..free(noncePtr)
        ..free(tagPtr)
        ..free(inPtr)
        ..free(outPtr);
      throw NoiseException('CNG: dechiffrement echoue (tag invalide ?) 0x'
          '${status.toUnsigned(32).toRadixString(16)}');
    }
    // COPIE AVANT liberation (meme raison que sealSync).
    final out = Uint8List(written);
    if (written > 0) out.setAll(0, outPtr.asTypedList(written));
    calloc
      ..free(resultPtr)
      ..free(auth)
      ..free(noncePtr)
      ..free(tagPtr)
      ..free(inPtr)
      ..free(outPtr);
    return out;
  }

  /// Libere les handles CNG (appel optionnel : le process les rend aussi).
  void dispose() {
    if (_hKey != 0) _destroyKey(_hKeyPtr, 0);
    if (_hAlg != 0) _closeAlg(_hAlgPtr, 0);
    if (_keyObject.address != 0) calloc.free(_keyObject);
    _hKey = 0;
    _hAlg = 0;
    _keyObject = nullptr;
  }
}
