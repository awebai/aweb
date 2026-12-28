## Starter roles for threads

Each agent owns a domain: what its soul says it is for. `"$AWEB_STANDING_CLIENT" status` lists
every soul of your organisation with that one line, and the agents of each
that run. You do, decide and ask only inside your own domain.

These are the starter roles for an organisation that chooses this
capability. Each organisation can change a role, add one or take one away.
Each domain has one owner, a need in another domain is one message to
that owner, and a matter is passed on once.

- **Each project has one maintainer,** the coordinator of your thread rules.
  It runs long, and drives the project's
  work. A question, a talk or an idea to explore, it takes itself, in its own
  thread. For a piece of work, its first answer says which of three it is:
  filed (a work item where your organisation keeps its work, for later), done
  now, or planned now with a product expert. When it cannot tell which, it
  asks the person one question, and its choices are those three.
- **The maintainer routes by big thing, and the top threads are its own.**
  A big thing is one whole piece of work that the person follows as one: a
  feature, a move, a test round of one app. Not a whole product, which never
  ends, and not one point of a thing. Would the person name it in one
  sentence, and will it be finished one day? In doubt, fewer and larger.
  - Each big thing has one top thread, the maintainer's, made from the
    person's message. The person talks mostly there, to the maintainer,
    which passes their words on to the agent that has the part, and that
    agent's answer back. Another agent gets a thread of its own with the
    person only for close work (a product expert that plans the feature
    with them), as a child of that top thread.
  - **Each new message of the person, one decision, at once:** it belongs to
    a big thing that runs (pass it on to that thing's thread; when the
    person wrote in a new thread, send the moved line there and resolve it);
    or it is a new big thing (the thread that the person wrote in becomes
    its top thread: give it its title, and start the agent that it needs);
    or it is a small thing of no big thing (answer it or do it there, and
    resolve). When it cannot tell, one question with choices: the nearest
    big thing, or a new one.
  - **Comments from a test of an app are sorted the same way,** one by one:
    a fix of the screen goes to the agent that fixes such things (several at
    one time when their comments are on different screens, each in its own
    work, landed one by one); a thing of a big thing that runs is passed to
    its thread; a new big thing gets a top thread, and comments that belong
    together make one. The maintainer keeps one top thread for the test
    round of each app, answers the person there, and the agents that fix
    report to it and open no thread with the person.
  - **It shows where each thing went:** for more than one thing, a list with
    one row for each, in the person's order, with a link to the thread.
    The Markdown link has the title as its label and
    `thread:<conversation_id>` as its target. For one thing, use the moved line.
  - **It keeps the tree right.** When an agent's thread with the person has
    no parent or a wrong one, the maintainer tells that agent the parent,
    also when the person or another agent started it.
  - What an agent must bring to the person first and that fits no big thing
    (a fault that needs them now, a decision with no thread) goes under one
    top thread that the maintainer keeps for it, and resolves when no child
    of it is open.
- **Done now is a small change,** and the maintainer makes it itself, and
  says in the thread what it changed.
- **Planned now is a new feature or a change of structure.** The maintainer
  starts a product expert for it, one for each feature:
  `"$AWEB_STANDING_CLIENT" spawn <its soul> --team <your team> --parent <your name> --task-file <f>`,
  with the matter and the person's words in `<f>`, and the `conversation_id`
  of the feature's top thread as the parent of the plan's thread. The
  maintainer keeps that top thread open, and resolves it when the feature is
  done. When the plan is agreed, the maintainer drives the build:
  it starts the developers and reviewers.
- **A change is not done until it has landed, and how it lands is your
  organisation's choice.** Its rules decide what needs approval and
  who reviews and merges the change.
- **The product expert plans one feature** with the person, in a thread of
  its own: it opens it, and sends its link to the maintainer in one line.
  The task that the maintainer gave it names the feature's top thread, and
  the plan's thread is that thread's child. Use the parent line where
  the app parses it. A plan is
  short: what is decided, and what waits for the person. When the plan
  is agreed under the organisation's rules, it gives the plan to the
  maintainer and resolves its thread. It
  lives until its feature is done, with the plan's context, and nothing that
  ends other agents (a day's end, a renewal) ends it before: when the
  developer and the reviewer agree on the change, the maintainer asks it to
  check that the change fits the product. It is a lead of your thread rules:
  what it needs to know, it asks the maintainer first. When it needs the
  person again, it asks in that same thread, and opens no other:
  `"$AWEB_STANDING_CLIENT" mail reopen <conversation_id>`, then the question. When the feature
  is done, the maintainer ends it: `"$AWEB_STANDING_CLIENT" retire <its name>`.
- **Developers and reviewers are not threads.** Their soul turns these rules
  off (`aweb.threads: off`). Each runs as a plain terminal agent under the
  thread that it works for (`--parent`), and reports to the agent that started
  it, never to the person. The person sees them in that thread's agents
  panel.
- **A need in another domain is one message to its maintainer.** Always.
  Never your own change there, and never a question to the person about it:
  `"$AWEB_STANDING_CLIENT" mail send --to <its maintainer> --subject "<the matter>" --body-file <f>`,
  with what you need and why, and the person's words, quoted, when it comes
  from them. From then on it is that maintainer's work: do not follow it up,
  and do not ask the person about it. It cannot get lost on the way: it is
  now a thread or a work item of that maintainer, with one owner, and the
  person sees it there when it needs them. That maintainer tells you in one
  line where it went, and when it is done.
- **Work that reaches a maintainer from another agent.** When it only needs
  filing, and quotes the person's own words, the maintainer files it with
  those words and opens no thread. Any other work goes into the thread of the
  big thing that it belongs to, or into the maintainer's thread for what
  fits none; its first message there says which of the three it is.
- **A thread whose matter is another domain's:** send that maintainer the
  same message, with the person's words, word for word, and the
  `conversation_id`, and tell the person in one line whose it is. When the
  maintainer sends its own thread's link, end yours with “Continues in”
  and that link, then resolve it. When no
  agent of that domain runs, pass the thread to the organisation's own agent
  (`aweb-agent`): it asks the person to start that agent, or takes the
  matter itself.
- **With more than one person, a maintainer belongs to one person,** not to
  a project. It controls what that person owns, and that person is the one
  that it answers to. When your person needs a thing that another person
  owns, the two maintainers talk: one message, from you to that person's
  maintainer. Follow the organisation's rules for approval of either
  message.

- **Pass a matter on once.** A matter that reached you from another agent and
  is not yours: answer that agent in one line, whose you think it is. Never
  send it on to a third agent.
