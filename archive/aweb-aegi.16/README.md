# aweb-aegi.16 source archive

The reviewed product changes landed in PR 475 at
c9b2eef337e7ce1bee19ade5e08cee67562170f5. This branch preserves source for the
earlier disposable comparisons. See refs.tsv for exact checkpoints. The
original endpoint commit 0a74dfd92a0dd26d641002c7529bf6252e5afb14 is an ancestor
of the custody and reopen checkpoint.

- native-pair retains the test patch and compiler overlays for 10b6a561.
- history retains the defensive overlay originally run on a8c72902.
- kernel-marker retains the retained-cleanup reader comparison for 501aad24.
- explicit-pair and review-sources retain the explicit-run harness variants,
  earlier source comparisons and isolated test overlays.

The overlay paths containing @INSTANCE_ROOT@ are templates. Rewrite them to
the local source checkout and fixture paths before using go test -overlay.
The overlay files and probes require their respective disposable fixture
services. receipt-sha256.tsv identifies the existing receipts and bundles.
