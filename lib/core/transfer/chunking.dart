import 'dart:convert' show utf8;

import '../constants.dart';
import '../crypto/sha256_stream.dart';

/// Decoupage dynamique des fichiers (chunking).
///
/// Principes :
///  - Un fichier est decoupe en [Strip] : bandes contigues reparties entre
///    les sockets paralleles. Chaque bande ecrit dans sa propre plage
///    d'offsets -> aucune ecriture entrelacee, aucune verrouillage.
///  - A l'interieur d'une bande, la taille des chunks est DYNAMIQUE : elle
///    demarre a [K.initialChunkBytes] et s'adapte au debit mesure
///    (augmente si le reseau sature la RAM/disque, diminue en cas de perte).
///  - L'integrite est verifiee par bande : SHA-256 continu calcule par
///    l'emetteur pendant la lecture et par le recepteur pendant l'ecriture,
///    compares au digest du manifeste.
///  - Le hachage global du fichier = SHA-256(digests concat de toutes les
///    bandes dans l'ordre) : deterministe, verifiable des que tout est recu.

/// Une bande contigue d'un fichier.
class Strip {
  Strip({
    required this.fileIndex,
    required this.stripIndex,
    required this.fileSize,
    required this.offset,
    required this.length,
  });

  final int fileIndex;
  final int stripIndex;
  final int fileSize;
  final int offset;
  final int length;

  String get key => '$fileIndex:$stripIndex';
}

/// Manifeste d'un lot de fichiers a transferer.
class TransferManifest {
  TransferManifest({required this.batchId, required this.files});

  final String batchId;

  /// Fichiers du lot, dans l'ordre.
  final List<ManifestFile> files;

  int get totalBytes => files.fold(0, (n, f) => n + f.size);

  /// Genere le plan de bandes pour tous les fichiers.
  ///
  /// IMPORTANT : le layout ne depend PAS du nombre de sockets de l'emetteur
  /// (toujours [K.parallelStreams]) pour que l'emetteur et le recepteur
  /// calculent exactement les memes bandes sans negociation supplementaire.
  List<Strip> planStrips({int maxStripsPerFile = K.parallelStreams}) {
    final strips = <Strip>[];
    for (var fi = 0; fi < files.length; fi++) {
      final f = files[fi];
      final n = stripCountFor(f.size, K.parallelStreams);
      final base = f.size ~/ n;
      final rem = f.size % n;
      var off = 0;
      for (var s = 0; s < n; s++) {
        final len = base + (s < rem ? 1 : 0);
        strips.add(Strip(
            fileIndex: fi, stripIndex: s, fileSize: f.size, offset: off, length: len));
        off += len;
      }
    }
    return strips;
  }

  /// Nombre de bandes : 1 pour les petits fichiers, sinon plafonne par
  /// [maxStrips] et par la taille (au moins 4 Mo par bande utile).
  static int stripCountFor(int size, int maxStrips) {
    if (size < 4 * 1024 * 1024) return 1;
    final bySize = size ~/ (4 * 1024 * 1024);
    return bySize.clamp(1, maxStrips);
  }
}

/// Un fichier du manifeste.
class ManifestFile {
  ManifestFile({
    required this.relPath,
    required this.size,
    required this.stripDigests,
    this.fileDigest,
  });

  final String relPath;
  final int size;
  final List<String> stripDigests;

  /// SHA-256 du fichier ENTIER (emetteur : calcule en streaming sur la
  /// source ; recepteur : recalcule sur le fichier livre avant acquittement).
  /// Null si le pair distant est une version anterieure sans cette verif.
  String? fileDigest;

  /// Chemin absolu local (cote emetteur uniquement, jamais serialise).
  String? absPath;

  /// Serialisation pour l'offre (meme format que OfferFile.fromJson).
  Map<String, dynamic> toJson() => {
        'p': relPath,
        's': size,
        'n': stripDigests.length,
        'd': stripDigests,
        if (fileDigest != null) 'fd': fileDigest,
      };
}

/// Planification / mesure du chunking dynamique.
class ChunkSizer {
  ChunkSizer({int initial = K.initialChunkBytes}) : current = initial;

  int current;
  // Moyenne mobile exponentielle du debit en octets/seconde.
  double _ewmaBps = 0;

  int get chunkSize => current;

  /// Met a jour la taille cible en fonction du debit observe (o/s).
  void observe(int bytes, Duration elapsed) {
    if (elapsed.inMilliseconds <= 0) return;
    final bps = bytes * 1000 / elapsed.inMilliseconds;
    _ewmaBps = _ewmaBps == 0 ? bps : (_ewmaBps * 0.8 + bps * 0.2);
    // Objectif : ~1/4 seconde de donnees par chunk, plafonne.
    final target = (_ewmaBps / 4).round().clamp(K.minChunkBytes, K.maxChunkBytes);
    current = target;
  }

  /// Retourne la taille du chunk a l'index [seq] dans une bande de [stripLen].
  int chunkLengthFor(int stripLen, int seq) {
    final remaining = stripLen - seq * current;
    return remaining.clamp(0, current);
  }
}

/// Hashage SHA-256 continu d'une bande (streaming, RAM constante).
class StripDigester {
  final _hasher = Hasher();

  void add(List<int> chunk) => _hasher.add(chunk);

  String close() => _hasher.close();
}

/// Calcule le digest d'un fichier en streaming disque (RAM constante).
/// Synchrone (hachage natif rapide) ; await sans effet pour les appelants.
String digestFileStreaming(String path, {int bufferSize = 1 << 20}) {
  return hashFileStreaming(path, bufferSize: bufferSize);
}

/// Hachage global du lot : SHA-256 de la concatenation des digests de bandes.
String overallDigest(List<String> stripDigests) {
  final h = Hasher();
  h.add(utf8.encode(stripDigests.join('|')));
  return h.close();
}
