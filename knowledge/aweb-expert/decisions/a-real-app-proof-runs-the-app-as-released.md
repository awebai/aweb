---
type: Decision
title: A real-app proof runs the app as released
description: A native-client acceptance counts a naapp app as a real-app proof only when it runs as released (released image and release service definition, an ordinary team member admitted through the product's identity commands, its own key and certificate files, its own app id, the manifest its runtime serves); a service token, source overlay or runner-written manifest makes it a fixture, which may support the lane but never counts as a second proof.
tags: [decision, acceptance, naapp, release, lanes]
timestamp: 2026-12-03
---

Ruled by the OSS coordinator on 2026-12-03 for the lane that qualifies the
native client's app install against naapp apps. The coordinator required the
released Tasks configuration and refused to count the lane's Folio fixture as
a real-app proof.

## Decision

An aweb lane counts a naapp app as a real-app proof only when the app runs as
released:

- its released image and its release service definition, copied byte for
  byte and extended only with what the definition leaves to a deployment
  (image, secret mounts, network, TLS where the lane has no front);
- as an ordinary team member admitted through the product's own identity
  commands, with only its own key and certificate files mounted;
- with its own app id, and the manifest its runtime fills and serves itself.

A registry service token, a source overlay or a runner-written manifest makes
the app a fixture. A fixture may stay in the lane as a supporting installed
app or as a named refusal control. It is never counted as a second real-app
proof.

## Why

The lane previously gave Tasks a privileged service token and a mounted
source directory with a runner-written manifest. It would have gone green
without proving the native client against the app any operator actually runs,
and the release would have looked qualified against a configuration nobody
deploys.

## How to apply

- Before claiming a real-app positive, compare the lane's service with the
  app's release definition line by line.
- A release definition need not be a Compose file. Folio's is its Render
  deployment template plus its operations documentation and README
  configuration. Look for the deployment template and operations docs before
  reporting that none exists; the first reading in this case missed them.
- Only when the release truly lacks an input the lane needs, report that
  boundary and keep the acceptance open. Do not invent a configuration.
- Give the lane deployment its own app id from the start. A released naapp app
  refuses to start with the hosted app id at any origin that is neither the
  hosted one nor loopback, so the installed command name, plugin directory and
  server row all follow the lane's id.
- The app serves the team its member credential belongs to, so it starts only
  after that team exists. When the lane creates the team mid-run, see
  [runtime-only compose values need their own file](/aweb-expert/lessons/runtime-only-compose-values-need-their-own-file.md).

This applies [acceptance must exercise the claimed operation](/coordinator/acceptance-must-exercise-the-claimed-operation.md)
to app deployments, in the same spirit as
[support claims follow the released public route](/coordinator/support-claims-follow-the-released-public-route.md).

## Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-12-03;
notes/real-app-proof-needs-the-released-deployment.md (task aweb-adyx.11.4;
coordinator rulings 5afa8ffb and e403c7be, and correction 17c0af7c,
source-reported; naapp fc42873b for the Tasks release definition and the
hosted-app-id refusal, naapp ee3666aa for Folio's release configuration).
When proposed, the lane implementing this was under review and had not run,
so real startup of the member-credential Tasks app was not yet proven.
