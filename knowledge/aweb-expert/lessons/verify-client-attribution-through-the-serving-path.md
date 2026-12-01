---
type: Lesson
title: Verify client attribution through the serving path
description: A trusted-proxy setting alone does not show that real clients get distinct rate-limit buckets. Check the ingress topology and the combined settings against the socket-peer fallback.
timestamp: 2026-12-01
---

A reviewer can verify a proxy trust condition in the implementation and still miss a mismatch between that condition and the deployed serving path. For rate-attribution changes, trace the peer that the service actually receives, the expected forwarding hops, the selected client address, and what the service does when that input is unavailable.

The AWID split review at source 6fc7328c checked both the peer and hop conditions in awid/src/awid/client_ip.py and compared them with awid/README.md. The socket-peer fallback follows the trust configuration. Treat a correctly configured serving path as an input to a review and verify the resulting attribution. A forwarding header is evidence only within the trusted ingress arrangement.
