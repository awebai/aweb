- Mail: after a person's or an agent's own key rotation, the mail they signed
  before it keeps its status, so a question their words closed stays closed.
  Before, every such mail re-read as `identity_mismatch` and the thread
  derived as unknown. The reader judges by the time its own service received
  the mail against the rotation in the registry's log, never by the signer's
  timestamp: what a retired key signs after the rotation is still an
  `identity_mismatch` (docs/trust-model.md, "Mail signed by a retired key").
