import 'dart:async';
import 'dart:convert';
import 'dart:io';

import '../constants.dart';
import '../crypto/key_store.dart' show DeviceIdentity, hexEncode;

/// Adresse IPv4 LAN de cette machine (premiere interface physique non
/// loopback). Sert au QR de reception (ip:port realistes).
Future<String?> localLanIpv4() async {
  try {
    for (final iface in await _lanInterfaces()) {
      for (final a in iface.addresses) {
        if (a.type == InternetAddressType.IPv4 && !a.isLoopback) return a.address;
      }
    }
  } catch (_) {}
  return null;
}

/// Interfaces LAN physiques : IPv4, non loopback, hors interfaces
/// virtuelles (VPN, VirtualBox, VMware, Hyper-V, WSL, TAP/TUN) dont les
/// sous-reseaux ne joignent pas les vrais appareils.
Future<List<NetworkInterface>> _lanInterfaces() async {
  final all = await NetworkInterface.list();
  final virtual = RegExp(
      r'virtualbox|vmware|hyper-v|wsl|loopback|tap|tun|utun|vpn|zerotier|tailscale',
      caseSensitive: false);
  return all
      .where((i) =>
          !virtual.hasMatch(i.name) &&
          i.addresses.any((a) =>
              a.type == InternetAddressType.IPv4 && !a.isLoopback))
      .toList();
}

/// Decouverte automatique des pairs sur le reseau local, 100% hors-ligne.
///
/// Deux canaux en parallele pour maximiser la couverture :
///  1. UDP broadcast 255.255.255.255 (reseau domestique classique),
///  2. UDP multicast 239.77.42.55 (reseau avec isolation client, plus fiable).
///
/// Chaque appareil emet une annonce periodique JSON :
///   { "app":"hyperdrop", "v":1, "id":"<hex16>", "name":"...", "port":52044 }
/// Les pairs sont oublies apres [K.beaconTtl] sans annonce (presence vivante).
///
/// Note mDNS : ce beacon rempli le meme role qu'une annonce mDNS
/// (_hyperdrop._tcp) tout en restant 100% Dart natif (aucun plugin natif),
/// donc fonctionnel identiquement sur Android, iOS, Windows, macOS, Linux.
class DiscoveryService {
  DiscoveryService({required this.identity, required this.dataPort, this.onPeersChanged});

  final DeviceIdentity identity;
  final int dataPort;

  /// Mode annonce aux pairs : true = recepteur actif (visible dans le radar
  /// des emetteurs) ; false = discret (l'appareil n'apparait nulle part).
  bool receiveMode = false;

  /// Notifie a chaque changement de la liste des pairs.
  final void Function(List<Peer> peers)? onPeersChanged;

  RawDatagramSocket? _socket;
  Timer? _beaconTimer;
  Timer? _pruneTimer;
  final Map<String, Peer> _peers = {};
  bool _started = false;

  /// Interfaces LAN en cache (resolues au demarrage, hors virtuelles).
  List<NetworkInterface>? _cachedIfaces;

  /// Derniere reponse unicast envoyee a chaque pair (anti-boucle : un beacon
  /// recu genere AU PLUS UNE reponse par [K.beaconInterval]).
  final Map<String, DateTime> _lastReply = {};

  /// Compteur de beacons : le balayage unicast (254 datagrammes) tourne
  /// 1 fois sur [sweepEvery] seulement, pour ne pas saturer le Wi-Fi.
  int _beaconCount = 0;
  static const int _sweepEvery = 3;

  /// Liste immuable des pairs vivants.
  List<Peer> get peers => List.unmodifiable(_peers.values);

  Future<void> start() async {
    if (_started) return;
    _started = true;

    final socket = await RawDatagramSocket.bind(
      InternetAddress.anyIPv4,
      K.discoveryPort,
      reuseAddress: true,
      reusePort: !Platform.isWindows, // reusePort non supporte sur Windows
    );
    socket.broadcastEnabled = true;
    // Rejoint le groupe multicast (ignored silencieusement si refuse).
    try {
      socket.joinMulticast(InternetAddress(K.multicastGroup));
    } catch (_) {
      // Sans multicast, le broadcast seul suffit dans la majorite des LAN.
    }
    _socket = socket;
    // Cache des interfaces LAN (resolu une fois au demarrage : les
    // changements de reseau sont rares en plein transfert).
    _cachedIfaces = await _lanInterfaces();
    _subs.add(socket.listen((event) {
      if (event == RawSocketEvent.read) {
        final dg = socket.receive();
        if (dg != null) _handleDatagram(dg);
      }
    }));

    _beaconTimer = Timer.periodic(K.beaconInterval, (_) => _beacon());
    _pruneTimer = Timer.periodic(K.beaconTtl, (_) => _prune());
    _beacon();
  }

  final List<StreamSubscription<dynamic>> _subs = [];

  void stop() {
    _beaconTimer?.cancel();
    _pruneTimer?.cancel();
    for (final s in _subs) {
      s.cancel();
    }
    _subs.clear();
    _socket?.close();
    _socket = null;
    _started = false;
  }

  /// Force une annonce immediate (apres un changement de reseau par ex.).
  void announce() => _beacon();

  void _beacon() {
    final socket = _socket;
    if (socket == null) return;
    final payload = utf8.encode(jsonEncode({
      'app': 'hyperdrop',
      'v': 1,
      'id': hexEncode(identity.id),
      'name': identity.name,
      'port': dataPort,
      'recv': receiveMode, // le pair en mode Envoi ne montre que les recepteurs
    }));
    // Double diffusion : multicast + broadcast global + broadcast dirige
    // par sous-reseau (x.y.z.255) de CHAQUE interface LAN. Le multicast
    // 239.x est frequently bloque par les routeurs/carte ; le broadcast
    // dirige passe partout ou IGMP snooping ne filtre pas le subnet.
    final targets = <InternetAddress>[
      InternetAddress('255.255.255.255'),
      InternetAddress(K.multicastGroup),
    ];
    _lanBroadcast().forEach(targets.add);
    for (final target in targets) {
      try {
        socket.send(payload, target, K.discoveryPort);
      } catch (_) {
        // Canal refuse : les autres canaux prennent le relai.
      }
    }

    // ---- Fallback unicast (isolation client Wi-Fi) ----
    // Beaucoup de box bloquent le broadcast/multicast ENTRE clients (isolation
    // AP) : les annonces n'arrivent jamais. L'unicast, lui, passe partout.
    // L'emetteur balaye donc son /24 en datagrammes unicast ; chaque
    // recepteur qui recoit une annonce (peu importe le canal) repond en
    // unicast direct (voir _handleDatagram), ce qui rend la decouverte
    // symetrique meme sans broadcast.
    _beaconCount++;
    if (!receiveMode && _beaconCount % _sweepEvery == 0) {
      unawaited(_sweepSubnet(socket, payload));
    }
  }

  /// Adresses de broadcast dirige (x.y.z.255) de chaque interface LAN.
  List<InternetAddress> _lanBroadcast() {
    final out = <InternetAddress>[];
    try {
      for (final iface in _cachedIfaces ?? const <NetworkInterface>[]) {
        for (final a in iface.addresses) {
          if (a.type != InternetAddressType.IPv4 || a.isLoopback) continue;
          final o = a.address.split('.');
          if (o.length != 4) continue;
          out.add(InternetAddress('${o[0]}.${o[1]}.${o[2]}.255'));
        }
      }
    } catch (_) {}
    return out;
  }

  /// Balayage unicast du /24 de chaque interface LAN physique.
  Future<void> _sweepSubnet(RawDatagramSocket socket, List<int> payload) async {
    try {
      for (final iface in _cachedIfaces ?? await _lanInterfaces()) {
        for (final addr in iface.addresses) {
          if (addr.type != InternetAddressType.IPv4 || addr.isLoopback) continue;
          final octets = addr.address.split('.');
          if (octets.length != 4) continue;
          final prefix = '${octets[0]}.${octets[1]}.${octets[2]}.';
          for (var i = 1; i <= 254; i++) {
            // Notre propre adresse : inutile (reseau interne de la machine).
            if (i == int.parse(octets[3])) continue;
            try {
              socket.send(payload, InternetAddress('$prefix$i'), K.discoveryPort);
            } catch (_) {
              continue;
            }
          }
        }
      }
    } catch (_) {
      // Interfaces indisponibles : le broadcast/multicast reste la base.
    }
  }

  void _handleDatagram(Datagram dg) {
    try {
      final m = jsonDecode(utf8.decode(dg.data)) as Map<String, dynamic>;
      if (m['app'] != 'hyperdrop' || m['v'] != 1) return;
      final id = m['id'] as String;
      if (id == hexEncode(identity.id)) return; // notre propre annonce
      final peer = Peer(
        id: id,
        name: m['name'] as String? ?? 'Inconnu',
        address: dg.address.address,
        dataPort: m['port'] as int? ?? K.dataPort,
        lastSeen: DateTime.now(),
        receiving: m['recv'] as bool? ?? false,
      );
      final existed = _peers[id];
      _peers[id] = peer;
      if (existed == null ||
          existed.address != peer.address ||
          existed.dataPort != peer.dataPort ||
          existed.receiving != peer.receiving) {
        onPeersChanged?.call(peers);
      } else {
        // Mise a jour silencieuse du lastSeen (pas de re-rendu inutile).
      }

      // ---- Reponse unicast ----
      // L'annonce arrive peut-etre par un canal qui ne nous atteint pas dans
      // l'autre sens (isolation AP : broadcast bloque). On repond donc en
      // unicast DIRECT a l'emetteur : sa table nous ajoute meme si notre
      // broadcast ne passe pas. Anti-boucle : 1 reponse max par pair et par
      // intervalle (sinon deux pairs se repondent a l'infini).
      final last = _lastReply[id];
      final now = DateTime.now();
      if (last == null || now.difference(last) >= K.beaconInterval * 2) {
        _lastReply[id] = now;
        try {
          final socket = _socket;
          if (socket != null) {
            final reply = utf8.encode(jsonEncode({
              'app': 'hyperdrop',
              'v': 1,
              'id': hexEncode(identity.id),
              'name': identity.name,
              'port': dataPort,
              'recv': receiveMode,
            }));
            socket.send(reply, InternetAddress(dg.address.address), K.discoveryPort);
          }
        } catch (_) {
          // Reponse impossible (reseau changeant) : la periode suivante reessaiera.
        }
      }
    } catch (_) {
      // Annonce corrompue / etrangere : ignoree.
    }
  }

  void _prune() {
    final now = DateTime.now();
    final before = _peers.length;
    _peers.removeWhere((_, p) => now.difference(p.lastSeen) > K.beaconTtl);
    if (_peers.length != before) onPeersChanged?.call(peers);
  }
}

/// Un pair decouvert sur le reseau local.
class Peer {
  Peer({
    required this.id,
    required this.name,
    required this.address,
    required this.dataPort,
    required this.lastSeen,
    this.receiving = false,
  });

  final String id; // hex 32 caracteres
  final String name;
  final String address; // IPv4
  final int dataPort;
  DateTime lastSeen;

  /// Le pair annonce etre en mode Reception (pret a recevoir des fichiers).
  bool receiving;

  /// Fraicheur de la presence (0 = tout frais) pour l'affichage radar.
  double get freshness {
    final age = DateTime.now().difference(lastSeen).inMilliseconds;
    return (1.0 - age / K.beaconTtl.inMilliseconds).clamp(0.0, 1.0);
  }
}
