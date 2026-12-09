import 'dart:io';

import 'package:desktop_drop/desktop_drop.dart';
import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:image_picker/image_picker.dart';
import 'package:mobile_scanner/mobile_scanner.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../../core/constants.dart';
import '../../core/discovery/discovery_service.dart';
import '../../state/engine.dart';
import '../../state/providers.dart';
import 'pairing_screen.dart';

/// Ecran principal, a la SHAREit : deux modes distincts.
///
///  - ENVOYER : choix des fichiers puis radar des appareils en mode
///    Reception ; un clic sur l'appareil lance le transfert.
///  - RECEVOIR : ecran d'attente (QR + PIN), reception automatique des
///    fichiers dans Telechargements.
class HomeScreen extends ConsumerStatefulWidget {
  const HomeScreen({super.key});

  @override
  ConsumerState<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends ConsumerState<HomeScreen> {
  bool _dragOver = false;
  List<String> _pendingPaths = [];

  /// Boites de dialogue deja affichees (anti-duplication).
  final Set<String> _dialogsShown = {};

  bool get _isDesktop =>
      [TargetPlatform.windows, TargetPlatform.macOS, TargetPlatform.linux]
          .contains(Theme.of(context).platform);

  @override
  Widget build(BuildContext context) {
    final state = ref.watch(transferManagerProvider);
    final receivers = state.peers.where((p) => p.receiving).toList()
      ..sort((a, b) => a.name.compareTo(b.name));

    // Offre entrante hors acceptation auto : boite de confirmation.
    ref.listen<TransferManagerState>(transferManagerProvider, (prev, next) {
      _handleIncoming(next);
    });

    // Mode Recevoir actif : ecran d'attente plein ecran.
    if (state.receiveMode) {
      return ReceiveWaitingScreen(
        pin: state.receivePin ?? '',
        selfName: state.selfName,
        jobs: state.jobs,
        autoAccept: state.autoAccept,
        storePath: state.storePath,
        localIp: state.localIp,
        dataPort: state.dataPort,
        onAutoAcceptChanged: (v) =>
            ref.read(transferEngineProvider).setAutoAccept(v),
        onStop: () =>
            ref.read(transferEngineProvider).stopReceiveMode(),
      );
    }

    return Scaffold(
      appBar: AppBar(title: Text('Hyperdrop — ${state.selfName}')),
      body: _isDesktop
          ? DropTarget(
              onDragEntered: (_) => setState(() => _dragOver = true),
              onDragExited: (_) => setState(() => _dragOver = false),
              onDragDone: (details) {
                setState(() => _dragOver = false);
                _pickReceiverAndSend(details.files.map((f) => f.path).toList());
              },
              child: _body(context, receivers),
            )
          : _body(context, receivers),
    );
  }

  // --------------------------------------------------------------------------
  // Corps : deux gros boutons de mode (ou radar si fichiers en attente).
  // --------------------------------------------------------------------------

  Widget _body(BuildContext context, List<Peer> receivers) {
    final hasPending = _pendingPaths.isNotEmpty;
    return Stack(
      children: [
        Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: hasPending
                ? _senderPanel(context, receivers)
                : _modeButtons(context),
          ),
        ),
        if (_dragOver)
          Container(
            color: Theme.of(context).colorScheme.primary.withOpacity(0.12),
            alignment: Alignment.center,
            child: Card(
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Text('Deposer pour envoyer',
                    style: Theme.of(context).textTheme.titleLarge),
              ),
            ),
          ),
      ],
    );
  }

  /// Ecran d'accueil : deux grandes actions, a la SHAREit.
  Widget _modeButtons(BuildContext context) {
    final theme = Theme.of(context);
    return Column(
      mainAxisSize: MainAxisSize.min,
      children: [
        Icon(Icons.bolt, size: 72, color: theme.colorScheme.primary),
        const SizedBox(height: 8),
        Text('Hyperdrop',
            style: theme.textTheme.headlineMedium
                ?.copyWith(fontWeight: FontWeight.bold)),
        const SizedBox(height: 8),
        Text('Transfert rapide hors-ligne, entre appareils proches',
            style: theme.textTheme.bodyMedium
                ?.copyWith(color: theme.colorScheme.onSurfaceVariant)),
        const SizedBox(height: 32),
        Row(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            _ModeButton(
              icon: Icons.upload_rounded,
              label: 'Envoyer',
              subtitle: 'Choisir des fichiers\net les envoyer',
              color: theme.colorScheme.primary,
              onTap: _pickAndSend,
            ),
            const SizedBox(width: 24),
            _ModeButton(
              icon: Icons.download_rounded,
              label: 'Recevoir',
              subtitle: 'Attendre des fichiers\nsur cet appareil',
              color: theme.colorScheme.secondary,
              onTap: () async {
                await ref.read(transferEngineProvider).startReceiveMode();
              },
            ),
          ],
        ),
        const SizedBox(height: 24),
        _TransferList(),
      ],
    );
  }

  /// Panneau emetteur : fichiers choisis + radar des recepteurs.
  Widget _senderPanel(BuildContext context, List<Peer> receivers) {
    final theme = Theme.of(context);
    return ConstrainedBox(
      constraints: const BoxConstraints(maxWidth: 420),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Card(
            child: Padding(
              padding: const EdgeInsets.all(12),
              child: Row(
                children: [
                  const Icon(Icons.attach_file),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      '${_pendingPaths.length} fichier(s) pret(s) — '
                      '${(_pendingBytes / (1024 * 1024)).toStringAsFixed(1)} Mo',
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                  IconButton(
                    tooltip: 'Changer les fichiers',
                    icon: const Icon(Icons.refresh),
                    onPressed: _pickAndSend,
                  ),
                  IconButton(
                    tooltip: 'Annuler l\'envoi',
                    icon: const Icon(Icons.close),
                    onPressed: () => setState(() => _pendingPaths = []),
                  ),
                ],
              ),
            ),
          ),
          // Transferts en cours/termines visibles SUR l'ecran d'envoi :
          // sinon l'emetteur mobile ne voit aucune progression (le radar
          // masque la liste principale).
          const SizedBox(height: 12),
          _TransferList(),
          const SizedBox(height: 12),
          Text('Appareils en attente de reception',
              style: theme.textTheme.titleMedium),
          const SizedBox(height: 8),
          if (receivers.isEmpty)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 24),
              child: Column(
                children: [
                  const CircularProgressIndicator(),
                  const SizedBox(height: 12),
                  const Text(
                      'Recherche des appareils en mode "Recevoir"...\n'
                      'Sur l\'autre appareil : appuyez sur Recevoir.',
                      textAlign: TextAlign.center),
                  // iOS : reseau local bloque silencieusement tant que la
                  // permission n'est pas accordee (aucune erreur visible
                  // du socket). Aide concrete, sans toucher au design.
                  if (Platform.isIOS)
                    const Padding(
                      padding: EdgeInsets.only(top: 12),
                      child: Text(
                          'Aucun appareil ? Autorisez le reseau local :\n'
                          'Reglages > Confidentialite et securite > '
                          'Reseau local > Hyperdrop.',
                          textAlign: TextAlign.center,
                          style: TextStyle(fontStyle: FontStyle.italic)),
                    ),
                  const SizedBox(height: 16),
                  // Connexion directe sans decouverte : scan du QR affiche
                  // par le recepteur, ou saisie manuelle ip:port + code.
                  Row(
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: [
                      if (Platform.isAndroid || Platform.isIOS)
                        OutlinedButton.icon(
                          icon: const Icon(Icons.qr_code_scanner),
                          label: const Text('Scanner le QR'),
                          onPressed: _scanQrAndSend,
                        ),
                      const SizedBox(width: 12),
                      OutlinedButton.icon(
                        icon: const Icon(Icons.lan_outlined),
                        label: const Text('IP manuelle'),
                        onPressed: _manualIpAndSend,
                      ),
                    ],
                  ),
                ],
              ),
            )
          else
            ...receivers.map((p) => Card(
                  child: ListTile(
                    leading: CircleAvatar(
                      child: Text(p.name.isEmpty ? '?' : p.name[0]),
                    ),
                    title: Text(p.name),
                    subtitle: Text('${p.address} — pret a recevoir'),
                    trailing: const Icon(Icons.send),
                    onTap: () => _sendTo(p),
                  ),
                )),
          const SizedBox(height: 8),
          _TransferList(),
        ],
      ),
    );
  }

  // --------------------------------------------------------------------------
  // Evenements entrants : acceptation du lot (hors mode auto).
  // --------------------------------------------------------------------------

  Future<void> _handleIncoming(TransferManagerState state) async {
    final inc = state.incomingPair;
    if (inc == null) return;

    // Etape 2 : le lot propose -> acceptation / refus.
    if (_dialogsShown.contains('offer-${inc.batchId}')) return;
    _dialogsShown.add('offer-${inc.batchId}');
    final accept = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        title: Text('${inc.peerName} veut envoyer ${inc.fileCount} fichier(s)'),
        content: Text(
            'Taille totale : ${(inc.totalBytes / (1024 * 1024)).toStringAsFixed(1)} Mo.\n\n'
            'Les fichiers seront enregistres dans le dossier Hyperdrop.'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('Refuser'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('Accepter'),
          ),
        ],
      ),
    );
    if (!mounted) return;
    ref.read(transferEngineProvider).resolveOffer(inc.batchId, accept ?? false);
  }

  // --------------------------------------------------------------------------
  // Actions.
  // --------------------------------------------------------------------------

  int get _pendingBytes {
    var total = 0;
    for (final p in _pendingPaths) {
      final t = FileSystemEntity.typeSync(p);
      if (t == FileSystemEntityType.file) total += File(p).lengthSync();
    }
    return total;
  }

  Future<void> _pickAndSend() async {
    // Mobile : menu de source (Fichiers / Galerie). Desktop : selecteur
    // de fichiers direct (pas de galerie pertinente).
    if (Platform.isAndroid || Platform.isIOS) {
      final source = await showModalBottomSheet<_SendSource>(
        context: context,
        builder: (context) => const _SourceSheet(),
      );
      if (source == null || !mounted) return;
      switch (source) {
        case _SendSource.files:
          await _pickFiles();
        case _SendSource.gallery:
          await _pickGalleryImages();
        case _SendSource.videos:
          await _pickGalleryVideos();
      }
      return;
    }
    await _pickFiles();
  }

  /// Selecteur de documents natif (Fichiers sur iOS).
  Future<void> _pickFiles() async {
    const typeGroup = XTypeGroup(label: 'fichiers');
    final files = await openFiles(acceptedTypeGroups: [typeGroup]);
    if (files.isEmpty) return;
    _pickReceiverAndSend(files.map((f) => f.path).toList());
  }

  /// Galerie : plusieurs photos a la fois (pellicule native iOS/Android).
  Future<void> _pickGalleryImages() async {
    final picker = ImagePicker();
    final images = await picker.pickMultiImage();
    if (images.isEmpty) return;
    // Les XFile de la galerie pointent vers un chemin lisible (copie temp
    // sur iOS, original sur Android) : envoyables tels quels.
    _pickReceiverAndSend(images.map((f) => f.path).toList());
  }

  /// Galerie : video (une par choix — le picker natif video est unitaire).
  Future<void> _pickGalleryVideos() async {
    final picker = ImagePicker();
    final video = await picker.pickVideo(source: ImageSource.gallery);
    if (video == null) return;
    _pickReceiverAndSend([video.path]);
  }

  /// Fichiers choisis : passe a la selection du recepteur (radar filtre).
  void _pickReceiverAndSend(List<String> paths) {
    if (paths.isEmpty) return;
    setState(() => _pendingPaths = paths);
  }

  /// Connexion directe par scan du QR affiche sur le recepteur :
  /// le deep-link contient ip:port et le code — l'envoi part sans decouverte.
  Future<void> _scanQrAndSend() async {
    if (_pendingPaths.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(
          content: Text('Choisissez d\'abord des fichiers a envoyer.')));
      return;
    }
    final Barcode? result = await Navigator.of(context).push(MaterialPageRoute(
      builder: (_) => const _QrScanPage(),
    ));
    if (result == null) return;
    final peer = _peerFromQr(result.rawValue ?? '');
    if (peer == null) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(
            content: Text('QR non reconnu (attendu : hyperdrop://ip:port?pin=xxxx).')));
      }
      return;
    }
    await _sendTo(peer);
  }

  /// Connexion directe par saisie manuelle ip:port (plan C : reseau bloquant
  /// la decouverte). Le code est saisi comme pour un pair du radar.
  Future<void> _manualIpAndSend() async {
    if (_pendingPaths.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(
          content: Text('Choisissez d\'abord des fichiers a envoyer.')));
      return;
    }
    final form = await showDialog<(String, int)?>(
      context: context,
      builder: (ctx) {
        final ipCtrl = TextEditingController();
        final portCtrl = TextEditingController(text: '${K.dataPort}');
        return AlertDialog(
          title: const Text('Connexion manuelle'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text('Adresse affichee sur l\'ecran "Recevoir" de '
                  'l\'autre appareil (ex. 192.168.1.42).'),
              const SizedBox(height: 12),
              TextField(
                controller: ipCtrl,
                autofocus: true,
                keyboardType: TextInputType.number,
                decoration: const InputDecoration(
                    border: OutlineInputBorder(), labelText: 'Adresse IP'),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: portCtrl,
                keyboardType: TextInputType.number,
                decoration: const InputDecoration(
                    border: OutlineInputBorder(), labelText: 'Port'),
              ),
            ],
          ),
          actions: [
            TextButton(
                onPressed: () => Navigator.pop(ctx),
                child: const Text('Annuler')),
            FilledButton(
              onPressed: () {
                final ip = ipCtrl.text.trim();
                final port = int.tryParse(portCtrl.text.trim()) ?? 0;
                if (ip.isEmpty || port <= 0 || port > 65535) return;
                Navigator.pop(ctx, (ip, port));
              },
              child: const Text('Connecter'),
            ),
          ],
        );
      },
    );
    if (form == null) return;
    final (ip, port) = form;
    await _sendTo(Peer(
      id: 'manual',
      name: ip,
      address: ip,
      dataPort: port,
      lastSeen: DateTime.now(),
    ));
  }

  /// Analyse un deep-link QR hyperdrop://ip:port?pin=xxxx -> Peer fictif.
  Peer? _peerFromQr(String raw) {
    final m = RegExp(r'^hyperdrop://([\d.]+):(\d+)\?pin=(\d{4})$').firstMatch(raw);
    if (m == null) return null;
    return Peer(
      id: 'qr',
      name: m.group(1)!,
      address: m.group(1)!,
      dataPort: int.parse(m.group(2)!),
      lastSeen: DateTime.now(),
    );
  }

  Future<void> _sendTo(Peer peer) async {
    final paths = _pendingPaths;
    if (paths.isEmpty) return;
    final sent = await showSendPairingDialog(context, ref, peer, paths);
    if (sent && mounted) {
      setState(() => _pendingPaths = []);
    }
  }
}

// ---------------------------------------------------------------------------
// Bouton de mode (grand, iconographie forte).
// ---------------------------------------------------------------------------

class _ModeButton extends StatelessWidget {
  const _ModeButton({
    required this.icon,
    required this.label,
    required this.subtitle,
    required this.color,
    required this.onTap,
  });

  final IconData icon;
  final String label;
  final String subtitle;
  final Color color;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    // Hauteur FLEXIBLE : le contenu definit la taille (mainAxisSize.min),
    // aucun risque d'overflow "BOTTOM OVERFLOWED BY N PIXELS".
    return SizedBox(
      width: 170,
      child: Card(
        elevation: 4,
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onTap,
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              mainAxisAlignment: MainAxisAlignment.center,
              children: [
                CircleAvatar(
                  radius: 32,
                  backgroundColor: color.withOpacity(0.15),
                  child: Icon(icon, size: 36, color: color),
                ),
                const SizedBox(height: 12),
                Text(label,
                    style: Theme.of(context).textTheme.titleLarge?.copyWith(
                        fontWeight: FontWeight.bold, color: color)),
                const SizedBox(height: 4),
                Text(subtitle,
                    textAlign: TextAlign.center,
                    style: Theme.of(context).textTheme.bodySmall),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

// ---------------------------------------------------------------------------
// Ecran d'attente du mode RECEVOIR : QR + PIN, acceptation automatique.
// ---------------------------------------------------------------------------

class ReceiveWaitingScreen extends ConsumerWidget {
  const ReceiveWaitingScreen({
    super.key,
    required this.pin,
    required this.selfName,
    required this.jobs,
    required this.autoAccept,
    required this.storePath,
    required this.dataPort,
    this.localIp,
    required this.onAutoAcceptChanged,
    required this.onStop,
  });

  final String pin;
  final String selfName;
  final List<TransferJob> jobs;
  final bool autoAccept;
  final String? storePath;
  final String? localIp;
  final int dataPort;
  final ValueChanged<bool> onAutoAcceptChanged;
  final VoidCallback onStop;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final theme = Theme.of(context);
    final activeJobs =
        jobs.where((j) => j.direction == TransferDirection.receive).toList();
    return Scaffold(
      appBar: AppBar(
        title: const Text('Recevoir'),
        actions: [
          IconButton(
            tooltip: 'Quitter le mode Reception',
            icon: const Icon(Icons.close),
            onPressed: onStop,
          ),
        ],
      ),
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 420),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(24),
                    child: Column(
                      children: [
                        Icon(Icons.wifi_tethering,
                            size: 56, color: theme.colorScheme.primary),
                        const SizedBox(height: 12),
                        Text('En attente de fichiers...',
                            style: theme.textTheme.titleLarge
                                ?.copyWith(fontWeight: FontWeight.bold)),
                        const SizedBox(height: 4),
                        Text(
                            '« $selfName » est visible sur le reseau local.\n'
                            'Sur l\'autre appareil : Envoyer, puis choisir '
                            'cet appareil et saisir le code.',
                            textAlign: TextAlign.center,
                            style: theme.textTheme.bodySmall),
                        const SizedBox(height: 20),
                        Text(pin,
                            style: theme.textTheme.displayMedium?.copyWith(
                                letterSpacing: 16,
                                fontWeight: FontWeight.bold,
                                color: theme.colorScheme.primary)),
                        const SizedBox(height: 16),
                        // QR complet : deep-link ip:port + code. Un scan
                        // cote emetteur connecte SANS decouverte reseau.
                        QrImageView(
                          data: 'hyperdrop://$localIp:$dataPort?pin=$pin',
                          size: 170,
                          backgroundColor: Colors.white,
                        ),
                        const SizedBox(height: 16),
                        // Adresse directe lisible : connexion manuelle
                        // possible meme si le radar est bloque.
                        Text('Adresse directe : $localIp:$dataPort',
                            textAlign: TextAlign.center,
                            style: theme.textTheme.bodySmall?.copyWith(
                                fontWeight: FontWeight.bold)),
                        const SizedBox(height: 16),
                        if (storePath != null)
                          Text('Les fichiers recus sont enregistres dans :\n'
                              '$storePath',
                              textAlign: TextAlign.center,
                              style: theme.textTheme.bodySmall),
                        const SizedBox(height: 8),
                        SwitchListTile(
                          title: const Text('Accepter automatiquement'),
                          subtitle: const Text(
                              'Sans confirmation a chaque reception'),
                          value: autoAccept,
                          onChanged: onAutoAcceptChanged,
                        ),
                      ],
                    ),
                  ),
                ),
                const SizedBox(height: 16),
                if (activeJobs.isEmpty)
                  Text('Aucune reception en cours.',
                      textAlign: TextAlign.center,
                      style: theme.textTheme.bodySmall)
                else
                  for (final job in activeJobs) _TransferTile(job: job),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

// ---------------------------------------------------------------------------
// Liste compacte des transferts (accueil + mode recevoir).
// ---------------------------------------------------------------------------

class _TransferList extends ConsumerWidget {
  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final jobs = ref.watch(transferManagerProvider).jobs;
    if (jobs.isEmpty) return const SizedBox.shrink();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text('Transferts', style: Theme.of(context).textTheme.titleMedium),
        const SizedBox(height: 4),
        for (final job in jobs.take(6)) _TransferTile(job: job),
      ],
    );
  }
}

// ---------------------------------------------------------------------------
// Tuile de transfert (progression temps reel, Mo/s).
// ---------------------------------------------------------------------------

class _TransferTile extends StatelessWidget {
  const _TransferTile({required this.job});

  final TransferJob job;

  /// Valeur explicite de la barre (0.0..1.0). null n'est JAMAIS retourne :
  /// une LinearProgressIndicator sans valeur boucle indefiniment.
  double get _barValue {
    switch (job.status) {
      case JobStatus.completed:
        return 1.0;
      case JobStatus.queued:
        return 0.0;
      case JobStatus.running:
        return job.progress.clamp(0.0, 1.0);
      case JobStatus.failed:
      case JobStatus.rejected:
      case JobStatus.cancelled:
        return job.progress.clamp(0.0, 1.0);
    }
  }

  String get _statusLabel {
    switch (job.status) {
      case JobStatus.queued:
        return 'En attente';
      case JobStatus.running:
        return 'En cours';
      case JobStatus.completed:
        return 'Termine';
      case JobStatus.failed:
        return 'Echec';
      case JobStatus.rejected:
        return 'Refuse';
      case JobStatus.cancelled:
        return 'Annule';
    }
  }

  IconData get _icon {
    switch (job.status) {
      case JobStatus.completed:
        return Icons.check_circle_outline;
      case JobStatus.failed:
      case JobStatus.rejected:
        return Icons.error_outline;
      case JobStatus.cancelled:
        return Icons.cancel_outlined;
      default:
        return job.direction == TransferDirection.send
            ? Icons.upload_outlined
            : Icons.download_outlined;
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final mbps = job.speedBps / (1024 * 1024);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(_icon, size: 20, color: theme.colorScheme.primary),
                const SizedBox(width: 8),
                Expanded(
                  child: Text('${job.direction == TransferDirection.send ? '→' : '←'} '
                      '${job.peerName} · ${job.label}',
                      overflow: TextOverflow.ellipsis),
                ),
                Text(_statusLabel, style: theme.textTheme.labelSmall),
              ],
            ),
            const SizedBox(height: 8),
            LinearProgressIndicator(
              // Jamais indeterminee : valeur reelle pendant le transfert,
              // figee a 1.0 quand Termine, figee a l'avancement atteint sinon.
              value: _barValue,
              minHeight: 6,
              color: job.status == JobStatus.failed ||
                      job.status == JobStatus.rejected
                  ? theme.colorScheme.error
                  : theme.colorScheme.primary,
            ),
            const SizedBox(height: 4),
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Text(
                  '${_fmtMB(job.doneBytes)} / ${_fmtMB(job.totalBytes)} Mo',
                  style: theme.textTheme.labelSmall,
                ),
                if (job.status == JobStatus.running)
                  Text('${mbps.toStringAsFixed(1)} Mo/s',
                      style: theme.textTheme.labelSmall?.copyWith(
                          color: theme.colorScheme.primary,
                          fontWeight: FontWeight.bold)),
              ],
            ),
            if (job.error != null)
              Padding(
                padding: const EdgeInsets.only(top: 4),
                child: Text(job.error!,
                    style: theme.textTheme.labelSmall
                        ?.copyWith(color: theme.colorScheme.error)),
              ),
          ],
        ),
      ),
    );
  }

  String _fmtMB(int b) => (b / (1024 * 1024)).toStringAsFixed(1);
}

/// Source d'envoi sur mobile : documents ou galerie.
enum _SendSource { files, gallery, videos }

/// Menu de choix de la source d'envoi (mobile) : l'utilisateur veut envoyer
/// soit des documents (app Fichiers), soit des photos/videos (pellicule).
class _SourceSheet extends StatelessWidget {
  const _SourceSheet();

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    Widget tile(IconData icon, String title, String subtitle, _SendSource s) {
      return ListTile(
        leading: Icon(icon, size: 32, color: theme.colorScheme.primary),
        title: Text(title),
        subtitle: Text(subtitle, style: theme.textTheme.bodySmall),
        onTap: () => Navigator.of(context).pop(s),
      );
    }

    return SafeArea(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          const SizedBox(height: 8),
          tile(Icons.folder_outlined, 'Fichiers',
              'Documents et tout autre fichier (app Fichiers)',
              _SendSource.files),
          tile(Icons.photo_outlined, 'Photos',
              'Plusieurs photos de la pellicule', _SendSource.gallery),
          tile(Icons.videocam_outlined, 'Videos',
              'Une video de la pellicule', _SendSource.videos),
          const SizedBox(height: 8),
        ],
      ),
    );
  }
}

/// Page de scan du QR du recepteur (mobile) : retourne le [Barcode] lu.
class _QrScanPage extends StatelessWidget {
  const _QrScanPage();

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Scanner le QR du recepteur')),
      body: MobileScanner(
        onDetect: (capture) {
          if (capture.barcodes.isEmpty) return;
          Navigator.of(context).pop(capture.barcodes.first);
        },
      ),
    );
  }
}
