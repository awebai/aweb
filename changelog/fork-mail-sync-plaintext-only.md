- In this fork, `aweb mail sync` sends into a thread only when the service says
  that the thread is plaintext, as upstream's does. Any other send is answered
  `not_sent`, where it was sent before with a notice on stderr or with none.
