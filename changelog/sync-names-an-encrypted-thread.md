- When `aweb mail sync` refuses a send because the thread is end-to-end
  encrypted, its `not_sent` line has `"reason":"encrypted_conversation_needs_key"`,
  the code of `aweb mail reply` there. It said only that the thread's mode could
  not be verified. Nothing was sent then either.
