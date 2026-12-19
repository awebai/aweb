## Changed

- **`aweb.threads` 0.6.1 takes upstream's merged text and the optional
  starter roles.** The rules are upstream's person–agent text, with the
  skills `work-in-threads` and `thread-messages`, and the roles of a
  maintainer, a product expert, developers and reviewers move to the new
  capability `aweb.threads-starter-roles`. The one addition to upstream's
  text is the client's `--parent` option for a thread's parent.
  `docs/aweb-threads.md` keeps what this fork's client and app do: the
  client's parent facts, who may hold a top-level thread, the person's
  `title: ` rename, and which lines the client leaves out of its text.
- **Both capabilities declare `compatibility.oats: ">=0.30.0"` and no
  `requiresLayers`** until the kernel's version reaches 0.71.0. Upstream's
  `">=0.71.0-0"` with `requiresLayers: ["messaging"]` admits no kernel of
  version 0.70.x, so no soul could load them. When the kernel reaches 0.71.0,
  both take upstream's range and `requiresLayers` back.
- **The `aweb-agent` soul loads `aweb.threads-starter-roles`** beside
  `aweb.threads`: its own text uses the starter roles' rules for passing a
  thread on.
