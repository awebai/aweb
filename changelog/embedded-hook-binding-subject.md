- **An embedding host can read a team's hook bindings and derive the subject
  an owner signs.** `aweb.embedding.list_hook_bindings` lists an app's
  bindings, each with the SHA-256 of the owner act that activated or revoked
  it. `aweb.embedding.hook_binding_owner_act_subject` gives the subject for
  `hook-binding.activate` or `hook-binding.revoke`, with the checks `aweb
  hooks` makes first: activation needs the app's origin to serve the pinned
  manifest and that manifest to declare the binding; revocation needs no
  origin. The HTTP routes and their answers are unchanged.
