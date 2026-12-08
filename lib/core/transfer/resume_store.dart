import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;

/// Persistance de l'etat de reprise cote recepteur.
///
/// Pour chaque lot (batchId) : bitmap `file -> strip -> bool` des bandes
/// deja acquises et verifiees. Persiste apres chaque bande terminee pour
/// survivre a un crash brutal de l'application (pas seulement du reseau).
class ResumeStore {
  ResumeStore(this._dir);

  final String _dir;

  String _path(String batchId) => p.join(_dir, '$batchId.resume.json');

  /// Charge le bitmap de reprise (false par defaut).
  List<List<bool>> load(String batchId, int fileCount) {
    final f = File(_path(batchId));
    if (!f.existsSync()) {
      return List.generate(fileCount, (_) => <bool>[]);
    }
    try {
      final raw = jsonDecode(f.readAsStringSync()) as List;
      return raw
          .map((dynamic l) => (l as List).cast<bool>().toList())
          .toList();
    } catch (_) {
      return List.generate(fileCount, (_) => <bool>[]);
    }
  }

  /// Sauvegarde le bitmap (atomicite : ecriture puis flush).
  void save(String batchId, int fileCount, List<List<bool>> strips) {
    Directory(_dir).createSync(recursive: true);
    final tmp = File('${_path(batchId)}.tmp');
    tmp.writeAsStringSync(jsonEncode(strips), flush: true);
    try {
      tmp.renameSync(_path(batchId));
    } catch (_) {
      // Renommage impossible : on garde le .tmp (la reprise fonctionnera
      // au prochain demarrage avec le fichier principal precedent).
    }
  }

  void clear(String batchId) {
    final f = File(_path(batchId));
    if (f.existsSync()) {
      try {
        f.deleteSync();
      } catch (_) {}
    }
  }
}
