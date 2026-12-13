## Features

- **`aweb.threads`: default rules for agents that work with a person in
  threads.** A new capability of `oats.framework`. An organisation lists it in
  `defaults.capabilities` of `aweb-org.yaml`, and `aweb-agent` always has it.
  A thread has one matter and one goal; a view at its top, a mail whose body
  starts with `view:` and whose first line is the goal, that the agent keeps
  true; an open question is the one sign that a thread waits for the person;
  when the goal is met the agent says so and resolves, and the app archives.
  An agent does only its own domain: a need in another domain is one message
  to that domain's owner, who decides where the work goes and opens its own
  thread with the person; a thread that reached the wrong agent is passed on
  once, and linked. No agent stands between the person and the owners. An
  agent answers at once, with a thinking line first. The reference page
  [aweb-threads.md](../aweb-threads.md) holds what an app parses, the
  archive rules, the contract of a decision step for routing and archive, and
  the `message_draft` event of a live draft (both not built). Nothing changes for an organisation that does not list it, except
  for `aweb-agent`.
- **The look loop, and `look-check`.** The skill `/aweb-look-loop` of
  `aweb.threads` is the loop for UI work: the person sees each change live,
  and review and merge come once, after they say that it looks right. Its
  command `look-check.mjs` checks a change against the person's words before
  the person is called: pictures at three widths from the machine's headless
  browser, and one fresh call of a small model that says pass or fail for
  each point. It needs a browser on the machine, and `claude` on `PATH` or a
  judge command in `AWEB_LOOK_JUDGE`.
- **`aweb-agent` sends a thread to its owner.** A thread that is not about
  the organisation's set-up goes to the agent whose domain it is, by the
  rules of `aweb.threads`. When no agent can take a matter, every other agent
  passes the thread to `aweb-agent`, and it asks the person one question: to
  start an agent of the soul that does that work, or to add a soul for it.
