import 'dart:async';
import 'dart:convert' show utf8;
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as c hide Hmac;
import 'package:crypto/crypto.dart' as c;

import '../constants.dart';
import 'aead.dart';
import 'noise_hkdf.dart';

/// Protocole d'appairage et de chiffrement de session.
///
/// Schema inspire de Noise XX avec pre-shared key (meme garantie
/// d'authentification mutuelle que TLS 1.3 avec PSK).
///
///   psk    = SHA-256("hyperdrop/psk|" + secretAppairage)
///            secretAppairage = code PIN a 4 chiffres OU secret du QR Code.
///
///   e1, e2 : ephemeres X25519.   sI, sR : cles statiques persistantes.
///   idI, idR : identifiants d'appareil (16 octets).
///
///   dh1 = X25519(e1, e2)   dh2 = X25519(e1, sR)   dh3 = X25519(sI, e2)
///
///   ikm        = dh1 || dh2 || dh3 || psk
///   transcript = SHA-256("hyperdrop/v1" | e1 | sI | idI | e2 | sR | idR)
///   prk        = HKDF-Extract(transcript, ikm)
///   cle I->R   = HKDF-Expand(prk, "hyperdrop/sk I2R")
///   cle R->I   = HKDF-Expand(prk, "hyperdrop/sk R2I")
///   nonceBase  = HKDF-Expand(prk, "hyperdrop/nonce")   (12 octets)
///
///   MAC1  = HMAC(psk, "hyperdrop/msg1" | e1 | sI | idI)
///   MAC2  = HMAC(psk, "hyperdrop/msg2" | e2 | sR | idR)
///   proofI= HMAC(prk, "hyperdrop/proofI" | idI | idR)
///   proofR= HMAC(prk, "hyperdrop/proofR" | idR | idI)
///
/// Un attaquant actif doit connaitre psk pour forger MAC1/MAC2 : impossible
/// avec un QR (secret 128 bits), limite par verrouillage avec un PIN.
///
/// Format des trames de poignee de main (en clair) :
///   msg1 : 01 | idI(16) | e1(32) | sI(32) | MAC1(32)
///   msg2 : 02 | idR(16) | e2(32) | sR(32) | MAC2(32)
///   msg3 : 03 | proofI(32)
///   msg4 : 04 | proofR(32)
/// Chaque trame est precedee d'une longueur u32 big-endian.
///
/// Apres la poignee de main : trames chiffrees [u32 len][ChaCha20-Poly1305],
/// nonce = nonceBase + compteur 8 octets par direction.

/// Erreurs du protocole.
class NoiseException implements Exception {
  NoiseException(this.message);
  final String message;
  @override
  String toString() => 'NoiseException: $message';
}

/// Transport abstrait (Socket dart:io en production, boucle locale en test).
abstract class NoiseTransport {
  void add(List<int> bytes);
  Stream<List<int>> get input;
  void close();
}

// =============================================================================
// FrameChannel : lecteur a abonnement unique.
//
// Un stream dart:io ne peut etre ecoute qu'une fois : le canal s'abonne des
// sa creation et bufferise les trames; toutes les lectures (poignee de main
// puis donnees chiffrees) passent par lui.
// =============================================================================
class FrameChannel {
  FrameChannel(this._transport) {
    _sub = _transport.input.listen(
      _onChunk,
      onError: (Object e) => _failAll(e),
      onDone: () {
        _failAll(NoiseException('connexion fermee'));
      },
      cancelOnError: true,
    );
  }

  final NoiseTransport _transport;

  StreamSubscription<List<int>>? _sub;

  // Tampon d'OCTETS brut (Uint8List). L'ancienne implementation utilisait
  // une List<int> : chaque octet y etait un entier BOXE (8 o de tas par
  // octet de donnees) et le cumul des copies par segment TCP plafonnait le
  // debit a ~8 Mo/s en boucle locale.
  Uint8List _buf = Uint8List(1 << 16);
  int _filled = 0;

  final List<Completer<Uint8List>> _waiters = [];

  void send(List<int> bytes) => _transport.add(bytes);

  /// Lit une trame complete [u32 len][body] (attend la reception).
  Future<Uint8List> read() {
    final completer = Completer<Uint8List>();
    _waiters.add(completer);
    _drain();
    return completer.future;
  }

  void close() {
    _sub?.cancel();
    _transport.close();
    _failAll(NoiseException('connexion fermee'));
  }

  void _failAll(Object e) {
    for (final w in _waiters) {
      if (!w.isCompleted) w.completeError(e);
    }
    _waiters.clear();
  }

  void _onChunk(List<int> chunk) {
    if (_filled + chunk.length > _buf.length) {
      var cap = _buf.length;
      while (cap < _filled + chunk.length) {
        cap *= 2;
      }
      final grown = Uint8List(cap);
      grown.setRange(0, _filled, _buf);
      _buf = grown;
    }
    _buf.setRange(_filled, _filled + chunk.length, chunk);
    _filled += chunk.length;
    _drain();
  }

  void _drain() {
    // NB : sans lecteur en attente, les trames restent bufferisees dans
    // _buf jusqu'au prochain read() ( jamais de removeAt sur liste vide).
    while (_waiters.isNotEmpty && _filled >= 4) {
      final len =
          (_buf[0] << 24) | (_buf[1] << 16) | (_buf[2] << 8) | _buf[3];
      if (len > K.maxFrameBytes) {
        _failAll(NoiseException('frame trop longue'));
        close();
        return;
      }
      if (_filled < 4 + len) return;
      // Copie de la trame (le tampon est ensuite recompacte).
      final frame = Uint8List.fromList(
          Uint8List.sublistView(_buf, 4, 4 + len));
      final rest = _filled - 4 - len;
      if (rest > 0) {
        _buf.setRange(0, rest, _buf, 4 + len);
      }
      _filled = rest;
      _waiters.removeAt(0).complete(frame);
    }
  }
}

/// Resultat d'une poignee de main reussie.
class NoiseHandshake {
  NoiseHandshake({
    required this.peerId,
    required this.sendKey,
    required this.recvKey,
    required this.nonceBase,
  });

  final Uint8List peerId; // 16 octets
  final Uint8List sendKey; // 32 octets (sens : moi -> peer)
  final Uint8List recvKey; // 32 octets (sens : peer -> moi)
  final Uint8List nonceBase; // 12 octets
}

/// Session chiffree bidirectionnelle.
class NoiseSession {
  NoiseSession._(this._channel, this._handshake);


  final FrameChannel _channel;
  final NoiseHandshake _handshake;
  // AEAD par direction (AES-256-GCM natif ou repli Dart), crees une fois
  // apres la poignee de main : la cle n'est plus reconstruite par trame.
  AeadCipher? _sendAead;
  AeadCipher? _recvAead;
  int _sendCounter = 0;
  int _recvCounter = 0;

  Uint8List get peerId => _handshake.peerId;

  /// Derrive la cle psk a partir du secret d'appairage (PIN ou QR).
  static Uint8List derivePsk(String pairingSecret) => Uint8List.fromList(
      c.sha256.convert(utf8.encode('hyperdrop/psk|$pairingSecret')).bytes);

  // ======================== COTE INITIATEUR ================================

  /// Effectue la poignee de main en tant qu'initiateur.
  ///
  /// [selfSeed] : graine 32 octets de la cle statique X25519 persistante.
  static Future<NoiseSession> initiate({
    required NoiseTransport transport,
    required Uint8List psk,
    required Uint8List selfId,
    required Uint8List selfSeed,
  }) async {
    final x = c.X25519();
    final channel = FrameChannel(transport);

    final e1 = await x.newKeyPair();
    final sI = await x.newKeyPairFromSeed(selfSeed);
    final e1Pub = await e1.extractPublicKey();
    final sIPub = await sI.extractPublicKey();

    final mac1 = _mac(psk, ['hyperdrop/msg1', e1Pub.bytes, sIPub.bytes, selfId]);

    // ---- msg1 ----
    channel.send(_frame([
      Uint8List.fromList(const [1]),
      selfId,
      e1Pub.bytes,
      sIPub.bytes,
      mac1,
    ]));

    // ---- msg2 ----
    final msg2 = await channel.read();
    // Le recepteur signale un appairage refuse (MAC1 invalide, code errone)
    // par une trame speciale 0xFF avant de couper — l'emetteur peut alors
    // echouer immediatement au lieu de croire a une coupure reseau.
    if (msg2.length == 1 && msg2[0] == 0xFF) {
      throw NoiseException('Code incorrect (refuse par le recepteur)');
    }
    const prefix2 =
        1 + K.deviceIdBytes + 2 * K.x25519PubBytes + K.handshakeMacBytes;
    if (msg2.length < prefix2 || msg2[0] != 2) {
      throw NoiseException('msg2 invalide');
    }
    final idR = _slice(msg2, 1, 1 + K.deviceIdBytes);
    final e2Pub =
        _slice(msg2, 1 + K.deviceIdBytes, 1 + K.deviceIdBytes + K.x25519PubBytes);
    final sRPub = _slice(msg2, 1 + K.deviceIdBytes + K.x25519PubBytes,
        1 + K.deviceIdBytes + 2 * K.x25519PubBytes);
    final mac2 = _slice(msg2, prefix2 - K.handshakeMacBytes, prefix2);

    final mac2Expect = _mac(psk, ['hyperdrop/msg2', e2Pub, sRPub, idR]);
    if (!_constEq(mac2, mac2Expect)) throw NoiseException('MAC2 invalide');

    // ---- Derivation des cles ----
    final dh1 = await _dh(e1, e2Pub);
    final dh2 = await _dh(e1, sRPub);
    final dh3 = await _dh(sI, e2Pub);
    final transcript = Uint8List.fromList(c.sha256
        .convert([...utf8.encode('hyperdrop/v1'), ...e1Pub.bytes,
          ...sIPub.bytes, ...selfId, ...e2Pub, ...sRPub, ...idR])
        .bytes);
    final prk = hkdfExtract(transcript, concatBytes([dh1, dh2, dh3, psk]));

    // ---- msg3 : preuve de l'initiateur ----
    channel.send(_frame([
      Uint8List.fromList(const [3]),
      _mac(prk, ['hyperdrop/proofI', selfId, idR]),
    ]));

    // ---- msg4 : preuve du repondeur ----
    final msg4 = await channel.read();
    if (msg4.length != 1 + K.handshakeMacBytes || msg4[0] != 4) {
      throw NoiseException('msg4 invalide');
    }
    final proofR = _slice(msg4, 1, msg4.length);
    final proofRExpect = _mac(prk, ['hyperdrop/proofR', idR, selfId]);
    if (!_constEq(proofR, proofRExpect)) {
      throw NoiseException('preuve du repondeur invalide');
    }

    final session = NoiseSession._(
        channel,
        NoiseHandshake(
          peerId: idR,
          sendKey: hkdfExpand(prk, utf8.encode('hyperdrop/sk I2R'), 32),
          recvKey: hkdfExpand(prk, utf8.encode('hyperdrop/sk R2I'), 32),
          nonceBase: hkdfExpand(prk, utf8.encode('hyperdrop/nonce'), 12),
        ));
    return session;
  }

  // ======================== COTE REPONDEUR =================================

  /// Effectue la poignee de main en tant que repondeur.
  ///
  /// [pskResolver] est appele avec l'identifiant de l'initiateur pour que
  /// l'interface demande a l'utilisateur le PIN / QR ; retourne null = refus.
  static Future<NoiseSession> respond({
    required NoiseTransport transport,
    required Uint8List selfId,
    required Uint8List selfSeed,
    required Future<Uint8List?> Function(Uint8List initiatorId) pskResolver,
  }) async {
    final x = c.X25519();
    final channel = FrameChannel(transport);

    // ---- msg1 ----
    final msg1 = await channel.read();
    const prefix1 =
        1 + K.deviceIdBytes + 2 * K.x25519PubBytes + K.handshakeMacBytes;
    if (msg1.length < prefix1 || msg1[0] != 1) {
      throw NoiseException('msg1 invalide');
    }
    final idI = _slice(msg1, 1, 1 + K.deviceIdBytes);
    final e1Pub =
        _slice(msg1, 1 + K.deviceIdBytes, 1 + K.deviceIdBytes + K.x25519PubBytes);
    final sIPub = _slice(msg1, 1 + K.deviceIdBytes + K.x25519PubBytes,
        1 + K.deviceIdBytes + 2 * K.x25519PubBytes);
    final mac1 = _slice(msg1, prefix1 - K.handshakeMacBytes, prefix1);

    final psk = await pskResolver(idI);
    if (psk == null) {
      throw NoiseException("appairage refuse par l'utilisateur");
    }

    final mac1Expect = _mac(psk, ['hyperdrop/msg1', e1Pub, sIPub, idI]);
    if (!_constEq(mac1, mac1Expect)) {
      // Trame 0xFF : informe l'emetteur que son secret d'appairage est mauvais.
      try {
        channel.send(_frame([Uint8List.fromList(const [0xFF])]));
      } catch (_) {}
      throw NoiseException('MAC1 invalide');
    }

    // ---- msg2 ----
    final e2 = await x.newKeyPair();
    final sR = await x.newKeyPairFromSeed(selfSeed);
    final e2Pub = await e2.extractPublicKey();
    final sRPub = await sR.extractPublicKey();

    final mac2 = _mac(psk, ['hyperdrop/msg2', e2Pub.bytes, sRPub.bytes, selfId]);
    channel.send(_frame([
      Uint8List.fromList(const [2]),
      selfId,
      e2Pub.bytes,
      sRPub.bytes,
      mac2,
    ]));

    final dh1 = await _dh(e2, e1Pub);
    final dh2 = await _dh(sR, e1Pub);
    final dh3 = await _dh(e2, sIPub);
    final transcript = Uint8List.fromList(c.sha256
        .convert([...utf8.encode('hyperdrop/v1'), ...e1Pub, ...sIPub,
          ...idI, ...e2Pub.bytes, ...sRPub.bytes, ...selfId])
        .bytes);
    final prk = hkdfExtract(transcript, concatBytes([dh1, dh2, dh3, psk]));

    // ---- msg3 ----
    final msg3 = await channel.read();
    if (msg3.length != 1 + K.handshakeMacBytes || msg3[0] != 3) {
      throw NoiseException('msg3 invalide');
    }
    final proofI = _slice(msg3, 1, msg3.length);
    final proofIExpect = _mac(prk, ['hyperdrop/proofI', idI, selfId]);
    if (!_constEq(proofI, proofIExpect)) {
      throw NoiseException("preuve de l'initiateur invalide");
    }

    // ---- msg4 ----
    channel.send(_frame([
      Uint8List.fromList(const [4]),
      _mac(prk, ['hyperdrop/proofR', selfId, idI]),
    ]));

    final session = NoiseSession._(
        channel,
        NoiseHandshake(
          peerId: idI,
          sendKey: hkdfExpand(prk, utf8.encode('hyperdrop/sk R2I'), 32),
          recvKey: hkdfExpand(prk, utf8.encode('hyperdrop/sk I2R'), 32),
          nonceBase: hkdfExpand(prk, utf8.encode('hyperdrop/nonce'), 12),
        ));
    return session;
  }

  // ======================== DONNEES CHIFFREES ==============================

  /// Envoie une trame chiffree [u32 len][ct+tag].
  Future<void> sendFrame(List<int> payload) async {
    // Pas de copie si l'appelant fournit deja un Uint8List (cas du flux de
    // donnees : evite de dupliquer plusieurs Mo par chunk).
    final plain = payload is Uint8List ? payload : Uint8List.fromList(payload);
    final ct = await encrypt(plain);
    final len = ByteData(4)..setUint32(0, ct.length);
    _channel.send(len.buffer.asUint8List());
    _channel.send(ct);
  }

  /// Lit une trame chiffree complete (attend la reception).
  Future<Uint8List> readFrame() async => decrypt(await _channel.read());

  void close() {
    _channel.close();
  }

  // ============================== INTERNE ==================================

  /// Chiffre un payload ; retourne ciphertext+tag (16 octets de tag).
  Future<Uint8List> encrypt(Uint8List plaintext) async {
    final nonce = _nonce(_sendCounter);
    _sendCounter++;
    return (_sendAead ??= AeadCipher.forKey(_handshake.sendKey))
        .seal(nonce, plaintext);
  }

  /// Dechiffre ciphertext+tag (16 octets de tag en fin).
  Future<Uint8List> decrypt(Uint8List data) async {
    if (data.length < 16) throw NoiseException('trame trop courte');
    final nonce = _nonce(_recvCounter);
    _recvCounter++;
    return (_recvAead ??= AeadCipher.forKey(_handshake.recvKey))
        .open(nonce, data);
  }

  /// Nonce = nonceBase + compteur (addition mod 2^64 sur les 8 derniers octets).
  Uint8List _nonce(int counter) {
    final n = Uint8List.fromList(_handshake.nonceBase);
    var carry = counter;
    for (var i = 11; i >= 4 && carry > 0; i--) {
      final v = n[i] + (carry & 0xFF);
      n[i] = v & 0xFF;
      carry = (carry >> 8) + (v >> 8);
    }
    return n;
  }
}

// ============================== HELPERS ======================================

Future<Uint8List> _dh(c.SimpleKeyPair priv, Uint8List pubBytes) async {
  final alg = c.X25519();
  final pub = c.SimplePublicKey(pubBytes, type: c.KeyPairType.x25519);
  final secret = await alg.sharedSecretKey(keyPair: priv, remotePublicKey: pub);
  return Uint8List.fromList(await secret.extractBytes());
}

Uint8List _mac(Uint8List key, List<Object> parts) {
  final bytes = <int>[];
  for (final p in parts) {
    if (p is String) {
      bytes.addAll(utf8.encode(p));
    } else {
      bytes.addAll(p as List<int>);
    }
  }
  return Uint8List.fromList(c.Hmac(c.sha256, key).convert(bytes).bytes);
}

bool _constEq(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  var r = 0;
  for (var i = 0; i < a.length; i++) {
    r |= a[i] ^ b[i];
  }
  return r == 0;
}

/// Construit une trame de poignee de main : [u32 len][parts concatenees].
List<int> _frame(List<List<int>> parts) {
  final body = <int>[];
  for (final p in parts) {
    body.addAll(p);
  }
  final len = ByteData(4)..setUint32(0, body.length);
  return [...len.buffer.asUint8List(), ...body];
}

Uint8List _slice(Uint8List src, int start, int end) =>
    Uint8List.fromList(src.sublist(start, end));
