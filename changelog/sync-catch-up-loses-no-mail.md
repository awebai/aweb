- A catch-up of `aweb mail sync` loses no mail that comes while it reads. A
  thread of a later page of the list (more than 100 threads) that got a mail
  then moved above the page to come, and its older mail had no line, also not
  later. And when a catch-up read longer than 2 minutes, a mail that came then
  into a thread that was read already could be passed by the next cursor. Now
  the top of the list is read again, and the cursor is the newest activity in
  the list when the catch-up began. So a `mail` line can come two times a little
  more often, as before with the same `message_id`.
