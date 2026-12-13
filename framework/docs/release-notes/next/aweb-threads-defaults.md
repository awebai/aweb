## Features

- **`aweb.threads`: default rules for agents that work with a person in
  threads.** A new capability of `oats.framework`. An organisation lists it in
  `defaults.capabilities` of `aweb-org.yaml`, and `aweb-agent` always has it.
  A thread has one matter, and a goal only when the person wants a result. A
  view, a mail whose body starts with `view:` (then an optional `goal:`
  line), shows where the thread stands; what it holds comes from the agent's
  capabilities and task, with no fixed form. An open question is the one sign
  that a thread needs the person; an agent that cannot do its task asks.
  When the thread is done the agent says so and resolves, and the app
  archives. With more agents: each project has one maintainer, which makes
  small changes itself (a setting of the person's own machines and tools it
  pushes with no pull request) and starts a product expert, in a thread of
  its own, for a new feature or a change of structure; the product expert
  lives until its feature is done; developers and reviewers are not
  threads (`aweb.threads: off` in their soul); a need in another domain is one
  message to that domain's maintainer, which makes the work item and opens the
  thread. An agent answers at once, with a thinking line first, except in the
  stream form, where its bridge sends both. The reference page
  [aweb-threads.md](../aweb-threads.md) holds what an app parses, the
  archive rules, the contract of the decision step for routing and archive
  (not built), and the `message_draft` event of a live draft. Nothing changes
  for an organisation that does not list it, except for `aweb-agent`.
- **`aweb-agent` sends a thread to its owner.** A thread that is not about
  the organisation's set-up goes to the agent whose domain it is, by the
  rules of `aweb.threads`. When no agent can take a matter, every other agent
  passes the thread to `aweb-agent`, and it asks the person one question: to
  start an agent of the soul that does that work, or to add a soul for it.
