import 'dart:math' as math;

import 'package:flutter/material.dart';

import '../../core/discovery/discovery_service.dart';

/// Radar visuel des pairs a proximite.
///
/// Cercles concentriques : la position angulaire d'un pair est derivee de
/// son identifiant (stable), le rayon pulse selon la fraicheur de sa
/// derniere annonce (plus c'est frais, plus le point est proche du centre).
class RadarView extends StatelessWidget {
  const RadarView({
    super.key,
    required this.peers,
    required this.onPeerTap,
    this.size = 260,
  });

  final List<Peer> peers;
  final ValueChanged<Peer> onPeerTap;
  final double size;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return SizedBox(
      width: size,
      height: size,
      child: CustomPaint(
        painter: _RadarPainter(theme: theme, peers: peers),
        child: Stack(
          children: [
            for (final peer in peers) _peerMarker(context, theme, peer),
          ],
        ),
      ),
    );
  }

  Widget _peerMarker(BuildContext context, ThemeData theme, Peer peer) {
    final pos = _position(peer);
    return Positioned(
      left: pos.$1 - 18,
      top: pos.$2 - 18,
      width: 36,
      height: 36,
      child: Tooltip(
        message: '${peer.name} (${peer.address})',
        child: Material(
          color: theme.colorScheme.primaryContainer,
          shape: const CircleBorder(),
          clipBehavior: Clip.antiAlias,
          elevation: 2,
          child: InkWell(
            onTap: () => onPeerTap(peer),
            child: Center(
              child: Text(
                peer.name.isEmpty ? '?' : peer.name[0].toUpperCase(),
                style: theme.textTheme.titleSmall?.copyWith(
                  color: theme.colorScheme.onPrimaryContainer,
                  fontWeight: FontWeight.bold,
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  /// Position (x, y) du pair : angle stable derive de l'id, rayon selon
  /// la fraicheur de l'annonce (plus frais = plus proche).
  (double, double) _position(Peer peer) {
    final angle = _stableAngle(peer.id) * 2 * math.pi;
    final radius = size / 2 * (0.35 + 0.55 * (1 - peer.freshness));
    final cx = size / 2;
    final cy = size / 2;
    return (cx + radius * math.cos(angle), cy + radius * math.sin(angle));
  }

  static double _stableAngle(String id) {
    var h = 0;
    for (final code in id.codeUnits) {
      h = (h * 31 + code) & 0x7FFFFFFF;
    }
    return (h % 1000) / 1000;
  }
}

class _RadarPainter extends CustomPainter {
  _RadarPainter({required this.theme, required this.peers});

  final ThemeData theme;
  final List<Peer> peers;

  @override
  void paint(Canvas canvas, Size size) {
    final c = Offset(size.width / 2, size.height / 2);
    final rings = 3;
    final maxR = size.width / 2 - 6;
    final ringColor = theme.colorScheme.outlineVariant;
    for (var i = 1; i <= rings; i++) {
      canvas.drawCircle(
          c, maxR * i / rings,
          Paint()
            ..style = PaintingStyle.stroke
            ..strokeWidth = 1
            ..color = ringColor);
    }
    // Balayage (aiguille) -> sensation de scan en temps reel.
    final sweep = Paint()
      ..shader = SweepGradient(
        colors: [
          theme.colorScheme.primary.withOpacity(0.0),
          theme.colorScheme.primary.withOpacity(0.35),
        ],
      ).createShader(Rect.fromCircle(center: c, radius: maxR));
    canvas.drawCircle(c, maxR, sweep..style = PaintingStyle.fill);
    canvas.drawCircle(c, 4, Paint()..color = theme.colorScheme.primary);
  }

  @override
  bool shouldRepaint(covariant _RadarPainter old) =>
      old.peers.length != peers.length ||
      old.theme.brightness != theme.brightness;
}
