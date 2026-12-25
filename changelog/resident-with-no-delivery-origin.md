- A mail or a chat to an address whose namespace names no delivery origin reaches
  its recipient when that identity lives on the same server, also when the server
  does not serve the address's namespace. Before, the server refused it as
  `recipient_route_missing` before it looked who lives there. A recipient that
  lives elsewhere is refused with that reason in every case. Once its
  owner sets a delivery origin, a send finds it within seconds.
