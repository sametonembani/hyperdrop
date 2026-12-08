import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'platform/background_service.dart';
import 'platform/share_bridge.dart';
import 'state/providers.dart';
import 'ui/screens/home_screen.dart';

void main(List<String> args) {
  WidgetsFlutterBinding.ensureInitialized();
  // Arguments de lancement (menu contextuel desktop : fichiers passes en args).
  ShareBridge.startupArgs = args;
  // Foreground service Android : survit au verrouillage de l'ecran.
  if (Platform.isAndroid) {
    BackgroundService.start();
  }
  runApp(const ProviderScope(child: HyperdropApp()));
}

class HyperdropApp extends ConsumerStatefulWidget {
  const HyperdropApp({super.key});

  @override
  ConsumerState<HyperdropApp> createState() => _HyperdropAppState();
}

class _HyperdropAppState extends ConsumerState<HyperdropApp> {
  @override
  void initState() {
    super.initState();
    // Pont natif : partages entrants (Share Sheet) + menus contextuels desktop.
    ShareBridge.instance.init(
      onPathsShared: _forwardSharedPaths,
    );
  }

  /// Redirige les fichiers recus via le Share Sheet vers l'UI.
  void _forwardSharedPaths(List<String> paths) {
    // Les fichiers partages sont stockes en attente ; l'utilisateur choisit
    // le destinataire sur le radar a la prochaine interaction.
    final engine = ref.read(transferEngineProvider);
    engine.queueSharedPaths(paths);
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Hyperdrop',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        colorSchemeSeed: const Color(0xFF3D5AFE),
        useMaterial3: true,
      ),
      darkTheme: ThemeData(
        colorSchemeSeed: const Color(0xFF3D5AFE),
        brightness: Brightness.dark,
        useMaterial3: true,
      ),
      home: const HomeScreen(),
    );
  }
}
