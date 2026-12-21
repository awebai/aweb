## Changed

- **Under aweb, the kernel's messages say `aweb:`, not `oats:`**. When aweb's
  launcher started the kernel, every failure and warning line the CLI prints
  on stderr, and the read session's notices, start with `aweb:`; the `oats`
  CLI still says `oats:`. The root test run's warning guard recognizes both
  `oats: warning:` and `aweb: warning:` lines.
