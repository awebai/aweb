- This fork after the merge of upstream's `one-organisation` at f724f50c: the
  service, the identities, the organisation and its machines are upstream's.
  The threads and the mail stay this fork's own where both had them: `aweb mail
  sync` (upstream's, with its operations on stdin, is not taken), `aweb mail
  state`, `aweb mail resolve`, `aweb spawn --for-thread` and the stream
  bridge. Under them come upstream's signed `thread_line` field, the
  state evidence in the list of conversations, and the read of one conversation
  by its ID. The bridge still mails a thinking line and its state lines only in
  a thread of the seat's person, and between two agents only the reply.
