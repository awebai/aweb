## Features

- **`aweb.threads`: default rules for agents that work with a person in
  threads.** A new capability of `oats.framework`. An organisation lists it in
  `defaults.capabilities` of `aweb-org.yaml`, and `aweb-agent` always has it.
  A thread has one matter, and a goal only when the person wants a result. A
  view, a mail whose body starts with `view:` (then an optional `goal:`
  line), shows where the thread stands; what it holds comes from the agent's
  capabilities and task, with no fixed form. An open question is the one sign
  that a thread needs the person; an agent that cannot do its task asks.
  An agent checks its own work before it calls the person, when it can.
  When the thread is done the agent says so and resolves, and the app
  archives. With more agents, four roles are the starter, which each
  organisation makes its own: each project has one maintainer, whose first
  answer to a piece of work says whether it is filed, done now or planned
  now. It makes small changes itself and starts a product expert, one
  for each feature, in a thread of its own, for a new feature or a change of
  structure; the product expert lives until its feature is done, and asks the
  person in that one thread; developers and reviewers are not threads
  (`aweb.threads: off` in their soul); a need in another domain is one
  message to that domain's maintainer, and from then on it is that
  maintainer's work: it files it, with no thread when it only needs filing
  and carries the person's words, or opens a thread with the person, so the
  work is not lost on the way. A change is not done until it has landed.
  How it lands is the organisation's
  choice; where its rules say nothing, the person says yes before a change
  takes effect. With more than one person, a maintainer belongs to one person, and
  a person signs off by hand on each message that goes to another person's
  maintainer. An
  agent answers at once, with a thinking line first, except in the
  stream form, where its bridge sends both. The reference page
  [aweb-threads.md](../aweb-threads.md) holds what an app parses, the
  archive rules, the contract of the decision step for routing and archive
  (not built; it names no model and no vendor, and a decision model is added
  on request through the organisation's aweb agent; it sends a new thread to
  an agent by itself, and only proposes a message into a thread that exists), how an organisation
  names its aweb agent (a permanent agent of the soul `aweb-agent` in
  `aweb-org.yaml`), the two rules that aweb recommends and does not make
  defaults ("A small change takes the small path" and "Agree once"), and the
  `message_draft` event of a live draft. Nothing changes
  for an organisation that does not list it, except for `aweb-agent`.
- **`aweb-agent` takes a new thread that aweb cannot place,** or that an
  agent passed on when no soul does its work. It finds out with the person
  what they meant, and passes the thread to the agent that owns it; or what
  is missing in the workspace, and offers to add it. It never asks the
  person to pick an agent. When none runs, the client starts one. A thread that an agent passed on because
  no agent of its soul runs gets one question: start that agent, or not now.
