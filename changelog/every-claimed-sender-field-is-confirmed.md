- A message is `verified` only when the service's row or the registry confirms
  every sender field it claims: the permanent ID, the address and the name. A
  sender without a permanent ID is verified by the service's member row alone, so
  a server that does not send `member_did_key` leaves their mail
  `verification_stale`; upgrade the server.
