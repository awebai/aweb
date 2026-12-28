- `aweb mail sync` sends into a thread only when the service says
  whether the thread is encrypted, and it sends as the thread is. When it
  cannot tell, the send is answered `not_sent`, where it was sent before
  with a notice on stderr or with none.
