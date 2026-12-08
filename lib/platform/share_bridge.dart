import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:receive_sharing_intent/receive_sharing_intent.dart';
import 'package:share_plus/share_plus.dart';

/// Pont avec les mecanismes natifs de partage :
///
///  - ANDROID / iOS (reception) : le Share Sheet systeme peut envoyer des
///    fichiers vers Hyperdrop -> partages stockes dans une file d'attente
///    consommee par l'UI.
///  - ANDROID / iOS (emission) : [shareFiles] ouvre le Share Sheet natif
///    pour envoyer des fichiers recus vers une autre application.
///  - DESKTOP (menu contextuel) : l'integration "Envoyer vers Hyperdrop"
///    est installee par le systeme d'exploitation (voir README, section
///    "Menu contextuel") ; elle relance Hyperdrop avec les chemins en
///    arguments. Ce pont recupere aussi les arguments de ligne de commande.
class ShareBridge {
  ShareBridge._();

  static final ShareBridge instance = ShareBridge._();

  /// Appelle avec les chemins recus via Share Sheet ou ligne de commande.
  void Function(List<String> paths)? onPathsShared;

  bool _initialized = false;

  /// Arguments de lancement du process (injete par main()).
  static List<String> startupArgs = const [];

  void init({
    required void Function(List<String> paths) onPathsShared,
  }) {
    if (_initialized) return;
    _initialized = true;
    this.onPathsShared = onPathsShared;

    if (Platform.isAndroid || Platform.isIOS) {
      // Fichiers partages pendant que l'app tourne.
      ReceiveSharingIntent.instance.getMediaStream().listen(
        (media) {
          final paths = media.map((m) => m.path).where((p) => p.isNotEmpty).toList();
          if (paths.isNotEmpty) onPathsShared(paths);
        },
        onError: (Object e) => debugPrint('ShareBridge stream: $e'),
      );
      // Fichiers partages ayant demarre l'app (cold start).
      ReceiveSharingIntent.instance.getInitialMedia().then((media) {
        final paths = media.map((m) => m.path).where((p) => p.isNotEmpty).toList();
        if (paths.isNotEmpty) onPathsShared(paths);
      });
    } else if (_isDesktop) {
      // Menu contextuel desktop : les fichiers sont passes en arguments
      // de la ligne de commande ("Envoyer vers Hyperdrop").
      Future<void>.delayed(const Duration(milliseconds: 300), () {
        final existing = startupArgs
            .where((a) => !a.startsWith('-') &&
                a.contains(Platform.pathSeparator) &&
                (File(a).existsSync() || Directory(a).existsSync()))
            .toList();
        if (existing.isNotEmpty) onPathsShared(existing);
      });
    }
  }

  static bool get _isDesktop =>
      Platform.isWindows || Platform.isMacOS || Platform.isLinux;

  /// Ouvre le Share Sheet natif pour des fichiers recus (mobile).
  Future<void> shareFiles(List<String> paths, {required String subject}) async {
    if (paths.isEmpty) return;
    final xFiles = paths.map((p) => XFile(p)).toList();
    await Share.shareXFiles(xFiles, subject: subject);
  }
}
