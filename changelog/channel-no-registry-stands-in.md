- **The channel and the wake that `aweb` starts refuse a home whose team entry names `https://api.awid.ai`.** That registry is frozen. Move the home to its new service and registry first; `registry_url` in the home's `teams.yaml` and `identity.yaml` says which one it names. The Claude Code plugin `aweb-channel` and the Pi extension `@awebai/pi`, which work with `aw`, still start there.

  The channel, the Pi extension and the wake now ask the registry that a sender's own domain names. Your own registry is asked only for your own domain, or your team's when you have no address, and for domains whose DNS record names no registry. When that record cannot be looked up, a first message is shown with the warning that it could not be checked now, the wake holds it until it verifies, and the log names the domain. A sender confirmed before stays confirmed.

  A registry is believed about a sender only when the key history it gives contains every key that you know of that sender from another registry.

  When a domain moved to another registry, an entry that your trust store keeps for a sender there can be out of date. Mail of the present holder then reads as `identity_mismatch` and its text is withheld. No command removes such an entry yet. `aweb mail show` still shows the message, marked `identity_mismatch`, so check with the sender in another way before you act on it.
