# Mailbox verifier

A self-hosted mailbox verifier for verified-email ID issuance. It serves the
two operations of the public interface in
[docs/id-certificates.md, "Mailbox verifier interface"](../docs/id-certificates.md):
a person's own key starts a challenge for their exact signed ID certificate
request, the verifier mails a 12-digit code to the invited address, and the
same key completes the challenge with that code. The answer is a
mailbox-verification statement that the issuer checks against the request it
is about to sign. No account or session is involved, and the statement grants
no team access.

The verifier holds its own Ed25519 statement key in its own SQLite store. It
never holds an issuer's key, and an issuer never holds the verifier's.

## Run it

```sh
aweb-mailbox-verifier --state /var/lib/mailbox-verifier init
aweb-mailbox-verifier --state /var/lib/mailbox-verifier public-key
aweb-mailbox-verifier --state /var/lib/mailbox-verifier serve \
  --base-url https://verify.example.com \
  --smtp-host smtp.example.com --mail-from verify@example.com \
  --smtp-username-file /run/secrets/smtp-username \
  --smtp-password-file /run/secrets/smtp-password
```

`init` creates the store and the statement key; `public-key` prints the key as
`{"did_key": ...}`. The issuer pins the base URL with that key, for example
`aweb-key-holder --mailbox-verifier https://verify.example.com=did:key:...`.

`--base-url` is the canonical base URL B (an https origin with an optional
path prefix). The operations are served at `B/v1/mailbox-challenges` and
`B/v1/mailbox-challenges/{challenge_id}/complete`, under B's full path, and a
request is accepted only when it is signed for B's origin and that full path.
A proxy in front must pass the path unchanged.

Mail is submitted to `--smtp-host` (port 587 by default) with STARTTLS, which is
required except to a loopback address. `--smtp-ca-file` names the CA bundle for
the relay's certificate when it is not in the system trust. The username and
password files are read once at start, are at most 1 KiB each and go together.
The verifier sees each caller as the TCP peer; it does not read forwarding
headers.

## What it keeps

A challenge lives 15 minutes. A correct code consumes it, and the statement
is signed and stored in the same transaction. The same key with the same code
gets the same statement bytes again until the statement expires, 24 hours
after the code was accepted. A serving verifier deletes, every ten minutes, completed
challenges whose statement has expired, other challenges a day past their
expiry, and limit events older than a day. A deleted challenge answers 404
`challenge_unknown`, and it is never signed again.

The limits are the interface's own: 5 tries a challenge, 10 wrong codes per
address and key in 24 hours, and mail limited to 5 an hour per address, 5 per
key and 20 per client.
