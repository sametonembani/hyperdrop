import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/discovery/discovery_service.dart';
import '../../state/providers.dart';

/// Cote EMETTEUR : saisie du code affiche sur l'ecran d'attente du
/// recepteur (mode "Recevoir"), puis lancement du transfert.
///
/// Retourne true si le transfert a ete lance.
Future<bool> showSendPairingDialog(
  BuildContext context,
  WidgetRef ref,
  Peer peer,
  List<String> paths,
) async {
  final controller = TextEditingController();
  final size = paths.length == 1
      ? paths.first.replaceAll('\\', '/').split('/').last
      : '${paths.length} fichiers';

  final pin = await showDialog<String>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => AlertDialog(
      title: Text('Envoyer a ${peer.name}'),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Text('Envoi de « $size ».\n\n'
              'Sur « ${peer.name} », un code a 4 chiffres est affiche '
              '(ecran Recevoir). Saisissez-le ici :'),
          const SizedBox(height: 12),
          TextField(
            controller: controller,
            autofocus: true,
            keyboardType: TextInputType.number,
            maxLength: 4,
            inputFormatters: [FilteringTextInputFormatter.digitsOnly],
            decoration: const InputDecoration(
              border: OutlineInputBorder(),
              counterText: '',
              labelText: 'Code de l\'appareil',
            ),
          ),
        ],
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(ctx).pop(),
          child: const Text('Annuler'),
        ),
        FilledButton(
          onPressed: () => Navigator.of(ctx).pop(controller.text),
          child: const Text('Envoyer'),
        ),
      ],
    ),
  );

  if (pin == null || pin.length != 4) return false;
  await ref
      .read(transferEngineProvider)
      .sendWithSecret(peer, pin, paths);
  return true;
}
