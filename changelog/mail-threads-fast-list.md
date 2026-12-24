- `aweb mail threads` no longer reads each thread with unread mail whole. It
  walks the unread inbox once, and reads only a thread that may hold a line in
  its unread mail or as its last mail, or that has an encrypted mail. The rows
  are the same as before. On a local service, a person's list of 50 unread
  threads of 10 plain mails takes 0.3 s and 7 requests; before, 2.9 s and 57. A
  list of encrypted threads takes as long as before.
