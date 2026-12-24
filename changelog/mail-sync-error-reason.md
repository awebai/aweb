- An `error` line of `aweb mail sync` may have a `reason` beside its `code`:
  `encrypted_conversation_needs_key` on a `not_sent` line, when the thread is
  end-to-end encrypted, and `selected_person_mismatch` on the `read_failed`
  line that the process prints before it ends with exit status 2, when another
  person is selected on the machine or their membership is another. Before,
  only stderr or the text of `message` said so.
