- **An embedding host can deliver a hook-binding owner act in process.**
  `aweb.embedding.activate_hook_binding` and `revoke_hook_binding` take the
  binding ID, the signed `aweb.owner-act/1` bytes and the signature, and verify
  the act exactly as `POST /v1/apps/hook-bindings/{binding_id}/activate|revoke`
  do. The act is the only authority; the team is the binding's own. The HTTP
  routes are unchanged.
