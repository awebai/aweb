- Programs that read aweb's JSON must check this change: a sender who has no
  permanent ID (`did:aw`) no longer has `from_address` (in `chat pending`
  `last_from_address`, in a thread the participant's `address`), in any command and
  also for mail stored before. Compare a sender by `from_stable_id` when they
  have a permanent ID and by `from_did` when they have none, never by an address
  or a name (docs/mail-and-chat.md, "Who sent it"). In text such a sender is
  shown by name, with the team when it is another one: `yara`, `ops~yara`.
