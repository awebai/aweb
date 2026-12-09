---
name: oats-upgrade
description: >-
  Use when someone asks to upgrade OATS, update to the latest version, or
  move a host to a newer OATS release: the Desktop, the CLI (the kernel), the
  pi bridge and each deployment's check. At this review checkpoint,
  upgrading OATS from this release is not available: the skill says so.
  Package pins are `/oats-package-pins`. Part of the setup and config of an
  OATS workspace (oats.setup); day-to-day operation inside an instance is
  aweb.core (formerly oats.core).
---

# Upgrading OATS to the latest version

**Not available at this review checkpoint.** This framework's release is
not published, so there is no release to upgrade to. The release that ships
it (the aweb executable with its private framework bundle, and its clean
install and upgrade) is the aweb release task. Tell the person
so in one sentence, and stop.

Never upgrade through the frozen OATS line in its place: `npm install -g
@awebai/oats`, its Desktop releases and the `awebai/oats` tags install a
different product. Package pins are `/oats-package-pins`.
