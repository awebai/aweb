- `aweb mail send` and `aweb chat` to an address whose namespace has no delivery
  origin reach a recipient on the same server again. The client refused them before
  the server could answer (`sender_route_missing`). For a recipient on another server
  the refusal is the server's again: `recipient_route_missing`.
