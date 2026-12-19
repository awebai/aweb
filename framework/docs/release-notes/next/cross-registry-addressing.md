## Fixed

- **Cross-registry plaintext mail and chat addressing** now independently
  discovers the registry for the recipient’s address and verifies its current
  identity before signing the recipient binding. Sends that require a binding
  report whether the authoritative registry confirmed the address is absent or
  the binding could not be verified.
