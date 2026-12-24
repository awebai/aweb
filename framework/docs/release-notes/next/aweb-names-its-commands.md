## Fixed

- **Under aweb, a message names the aweb command.** A refusal or hint that
  names a command aweb hands to the framework (`spawn`, `status`, `stop`,
  `start`, `retire`, `session input|inspect`, `schedule list|show|test`,
  `trigger list|show|status|test`, `automations refresh`) now reads
  `aweb <command>` when aweb started the framework, as its prefix already
  did. The `oats` CLI keeps its own name.
