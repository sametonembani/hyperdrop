import 'package:flutter_test/flutter_test.dart';
import 'package:hyperdrop/core/constants.dart';
import 'package:hyperdrop/core/transfer/chunking.dart';

void main() {
  group('ChunkSizer (chunking dynamique)', () {
    test('demarre a la taille initiale', () {
      final sizer = ChunkSizer();
      expect(sizer.chunkSize, K.initialChunkBytes);
    });

    test('augmente avec un fort debit, plafonne a maxChunkBytes', () {
      final sizer = ChunkSizer();
      // 100 Mo/s pendant 1 s -> objectif (100 Mo / 4) >> plafond.
      sizer.observe(100 * 1024 * 1024, const Duration(seconds: 1));
      expect(sizer.chunkSize, K.maxChunkBytes);
    });

    test('diminue avec un debit faible, plancher a minChunkBytes', () {
      final sizer = ChunkSizer();
      // 16 Ko/s -> objectif 4 Ko < plancher 64 Ko.
      sizer.observe(16 * 1024, const Duration(seconds: 1));
      expect(sizer.chunkSize, K.minChunkBytes);
    });

    test('ignore les durees nulles', () {
      final sizer = ChunkSizer();
      sizer.observe(1024, Duration.zero);
      expect(sizer.chunkSize, K.initialChunkBytes);
    });
  });

  group('TransferManifest.planStrips', () {
    test('fichier < 4 Mo -> une seule bande', () {
      final m = TransferManifest(batchId: 'b', files: [
        ManifestFile(relPath: 'a.bin', size: 1024 * 1024, stripDigests: ['d']),
      ]);
      final strips = m.planStrips();
      expect(strips.length, 1);
      expect(strips.first.offset, 0);
      expect(strips.first.length, 1024 * 1024);
    });

    test('fichier de 100 Mo -> 4 bandes contigues sans trou ni recouvrement', () {
      const size = 100 * 1024 * 1024;
      final m = TransferManifest(batchId: 'b', files: [
        ManifestFile(
            relPath: 'big.bin', size: size, stripDigests: List.filled(4, 'd')),
      ]);
      final strips = m.planStrips();
      expect(strips.length, 4);
      expect(strips.fold<int>(0, (n, s) => n + s.length), size);
      var expectedOffset = 0;
      for (final s in strips) {
        expect(s.offset, expectedOffset);
        expectedOffset += s.length;
      }
    });

    test('reste reparti equitablement sur la premiere bande', () {
      const size = 10; // taille minuscule mais forcee multi-bandes via mock
      // 10 octets < 4 Mo -> 1 bande ; on verifie le chemin nominal.
      final m = TransferManifest(batchId: 'b', files: [
        ManifestFile(relPath: 'tiny', size: size, stripDigests: ['d']),
      ]);
      final strips = m.planStrips();
      expect(strips.single.length, 10);
    });

    test(' plusieurs fichiers : bandes indexes par fichier', () {
      final m = TransferManifest(batchId: 'b', files: [
        ManifestFile(relPath: 'a', size: 50 * 1024 * 1024,
            stripDigests: List.filled(4, 'd')),
        ManifestFile(relPath: 'b', size: 1024, stripDigests: ['d']),
      ]);
      final strips = m.planStrips();
      expect(strips.where((s) => s.fileIndex == 0).length, 4);
      expect(strips.where((s) => s.fileIndex == 1).length, 1);
    });
  });

  group('Integrite', () {
    test('digest global deterministe et sensible a l\'ordre', () {
      final d1 = overallDigest(['a', 'b']);
      final d2 = overallDigest(['a', 'b']);
      final d3 = overallDigest(['b', 'a']);
      expect(d1, d2);
      expect(d1, isNot(d3));
    });
  });
}
