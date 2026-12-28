## Changed

- **`aweb.threads` says how coordinators and leads share what they know.** A
  coordinator reads the coordinators' channel before it acts, posts there in
  the same turn what the others need, and answers a lead's question in the turn
  in which it comes. Before the person is asked, a lead asks its coordinator,
  and a coordinator the other coordinators; after 10 minutes with no answer,
  the one that has the question asks the person. What only the person can give,
  such as a sign-off or a look at a screen, goes straight to them. Behind
  the stream bridge the warm agent no longer reads the channel each hour, as
  new lines reach it by themselves; an agent in another session still does. In
  `aweb.threads-starter-roles` the maintainer is that coordinator, and the
  product expert a lead.
- **This text needs the client of the same release.** An earlier client refuses
  the `--kind` and `--body-file` that it names for `aweb coordinators post` and
  `take` (exit 2). `aweb refresh --live` gives a running agent the text and
  leaves its client as it is, so bring this release to a running agent with a
  restart, not with `--live` alone.
