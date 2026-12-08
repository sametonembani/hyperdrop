import 'dart:convert';
import 'dart:typed_data';

/// Messages applicatifs du protocole Hyperdrop (JSON chiffres par Noise).
///
/// Types de messages :
///   hello   : annonce du nom de l'appareil a l'ouverture de session.
///   offer   : proposition d'un lot de fichiers (manifeste complet).
///   accept  : le recepteur accepte le lot.
///   resume  : le recepteur signale une reprise -> liste des strips deja acquis.
///   begin   : demarrage du streaming (les trames binaires suivent).
///   done    : fin du lot, avec resume des resultats.
///   error   : erreur cote distant.

/// Message generique serialise en JSON.
class ProtoMessage {
  ProtoMessage(this.type, this.fields);

  final String type;
  final Map<String, dynamic> fields;

  Map<String, dynamic> toJson() => {'t': type, ...fields};

  Uint8List encode() => Uint8List.fromList(utf8.encode(jsonEncode(toJson())));

  static ProtoMessage decode(Uint8List bytes) {
    final map = jsonDecode(utf8.decode(bytes, allowMalformed: true)) as Map<String, dynamic>;
    return ProtoMessage(map['t'] as String, map);
  }

  static ProtoMessage hello({required String name}) =>
      ProtoMessage('hello', {'name': name});

  static ProtoMessage offer({
    required String batchId,
    required List<Map<String, dynamic>> files,
  }) =>
      ProtoMessage('offer', {'batch': batchId, 'files': files});

  static ProtoMessage accept({required String batchId}) =>
      ProtoMessage('accept', {'batch': batchId});

  static ProtoMessage reject({required String batchId, String reason = ''}) =>
      ProtoMessage('reject', {'batch': batchId, 'reason': reason});

  /// stripsDone : par fichier, nombre d'octets deja recus par strip
  /// [[f0s0, f0s1], [f1s0]].
  static ProtoMessage resume({
    required String batchId,
    required List<List<int>> stripsDone,
  }) =>
      ProtoMessage('resume', {'batch': batchId, 'done': stripsDone});

  static ProtoMessage begin({required String batchId}) =>
      ProtoMessage('begin', {'batch': batchId});

  /// Socket parallele se rattachant a un lot deja negocie.
  static ProtoMessage attach({required String batchId}) =>
      ProtoMessage('attach', {'batch': batchId});

  static ProtoMessage done({
    required String batchId,
    required List<String> digests,
  }) =>
      ProtoMessage('done', {'batch': batchId, 'digests': digests});

  static ProtoMessage error(String message) =>
      ProtoMessage('error', {'message': message});

  List<int> fieldIntList(String key) =>
      (fields[key] as List? ?? []).cast<int>().toList();

  List<List<int>> fieldIntListList(String key) =>
      (fields[key] as List? ?? []).map((dynamic e) => (e as List).cast<int>().toList()).toList();

  List<String> fieldStringList(String key) =>
      (fields[key] as List? ?? []).cast<String>().toList();
}

/// Description d'un fichier dans un manifeste d'offre.
class OfferFile {
  OfferFile({
    required this.relPath,
    required this.size,
    required this.stripCount,
    required this.stripDigests,
    this.fileDigest,
  });

  /// Chemin relatif (incluant le dossier d'origine, s'il y a lieu).
  final String relPath;

  /// Taille totale en octets.
  final int size;

  /// Nombre de bandes contigues (strips) dans lesquelles le fichier est decoupe.
  final int stripCount;

  /// SHA-256 de chaque bande, en ordre de fichier.
  final List<String> stripDigests;

  /// SHA-256 du fichier ENTIER (calcule en streaming sur la source par
  /// l'emetteur). Permet au recepteur de verifier le fichier livre de bout
  /// en bout avant d'acquitter le lot, et a l'emetteur de n'afficher
  /// "Termine" qu'apres cet acquittement verifie.
  final String? fileDigest;

  Map<String, dynamic> toJson() => {
        'p': relPath,
        's': size,
        'n': stripCount,
        'd': stripDigests,
        if (fileDigest != null) 'fd': fileDigest,
      };

  static OfferFile fromJson(Map<String, dynamic> j) => OfferFile(
        relPath: j['p'] as String,
        size: j['s'] as int,
        stripCount: j['n'] as int,
        stripDigests: (j['d'] as List).cast<String>(),
        fileDigest: j['fd'] as String?,
      );
}

/// Trame binaire de donnees (apres le 'begin', chiffree par Noise).
///
/// Format clair avant chiffrement :
///   [u8 kind=1][u16 fileId][u16 stripIdx][u64 offset][u32 payloadLen]
///   [payload]
///
/// L'offset explicite rend le recepteur independant de toute strategie de
/// chunking de l'emetteur (chunking dynamique sans renegociation).
/// L'integrite est verifiee au niveau du strip : SHA-256 continu calcule
/// par l'emetteur pendant la lecture et par le recepteur pendant l'ecriture,
/// compares au digest du manifeste.
class DataHeader {
  DataHeader(this.fileId, this.stripIdx, this.offset, this.payloadLen);

  static const int kind = 1;

  /// kind(1) + fileId(2) + stripIdx(2) + offset(8) + payloadLen(4)
  static const int encodedLength = 17;

  final int fileId;
  final int stripIdx;
  final int offset;
  final int payloadLen;

  Uint8List encode() {
    final b = ByteData(encodedLength);
    b.setUint8(0, kind);
    b.setUint16(1, fileId);
    b.setUint16(3, stripIdx);
    b.setUint64(5, offset);
    b.setUint32(13, payloadLen);
    return b.buffer.asUint8List();
  }

  static DataHeader decode(Uint8List bytes) {
    final b = ByteData.sublistView(bytes);
    if (b.lengthInBytes < encodedLength || b.getUint8(0) != kind) {
      throw const FormatException('entete de donnees invalide');
    }
    return DataHeader(
      b.getUint16(1),
      b.getUint16(3),
      b.getUint64(5),
      b.getUint32(13),
    );
  }
}
