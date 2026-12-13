## Features

- **`aweb.threads`: default rules for agents that work with a person in
  threads.** A new capability of `oats.framework`. An organisation lists it in
  `defaults.capabilities` of `aweb-org.yaml`, and every agent then follows the
  same rules: it does only its own domain, and sends a need in another domain
  as one message to that domain's owner, who decides where the work goes and
  opens a thread for it; one matter for each thread, with a pinned view
  (a mail whose body starts with `view:`) that the agent keeps true; a plan is
  a thread, answered on a quoted part; resolve when the matter is done; answer
  at once, with a thinking line at once; and the look loop for UI work. It is
  the one place of the thinking line, v1, the wire convention every app
  parses. Nothing changes for an organisation that does not list it.
- **`ui-qa`, the QA agent of UI work.** A new package soul: it checks one
  change against the person's words, word for word, with screenshots, and
  reports pass or fail for each point. Like every package soul it has no
  launch preference: a machine runs it on a cheap, fast model through
  `souls.launch` in `oats-local.yaml`.
