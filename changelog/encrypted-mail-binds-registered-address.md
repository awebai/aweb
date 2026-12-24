- **Encrypted mail is bound only to a registered address.** The coordination
  server used to require, in an encrypted mail's recipient, whatever address the
  sender typed, including `<team domain>/<name>` for a teammate whose identity
  has no registered address. That mail was stored and reported delivered, and
  its recipient could never open it. The server now binds a recipient only to
  the address the registry gave. A client that names an address for a `did:aw`
  recipient with none registered gets `422` with `encrypted envelope recipient
  address not registered`, and nothing is stored: send again to the bare name,
  or to a registered address, with no address in the envelope's recipient. A
  recipient whose address is registered is bound to it as before.
