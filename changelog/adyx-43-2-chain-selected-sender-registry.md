- Mail and chat: a colleague whose ID lives at another registry than the
  team's, and who mails without an address, now reads as verified when the
  registry their ID chain selects holds and verifies their ID and current key.
  Before, the recipient saw `verification_stale`, and a person's mail sync
  stopped at that message. A registry that does not verify the chain still
  gives `verification_stale`, and an ID the team's registry already verified
  stays there.
