## Fixed

- **Cross-registry plaintext mail and chat addressing** now independently
  selects the registry for the recipient’s address, including the configured
  registry where outbound policy calls for it, and verifies the current
  identity before signing the recipient binding. Sends that require a binding
  report whether the authoritative registry confirmed the address is absent or
  the binding could not be verified.
