# Changelog

New entries go in files of their own under `changelog/`; see
[Changelog entries](docs/contributing.md#changelog-entries).

## Unreleased

- When a registry answers with a server error, or names nobody, while the computer sleeps or is very busy, `aweb` asks again too, and the message waits until then.
- The channel asks again after it was held up.
- In the text of an event that an agent is given, a sender's name and each other fact about the message are on one line. For Codex and Pi, each line of a message's body also begins with `> `. In Claude Code the body looks as before. `aweb chat pending` prints a sender's name on one line.
- A 502 from a proxy, or an answer that breaks off, no longer counts as a mail that was not sent: `aweb` looks the mail up by its ID, as after a lost answer. With `--parent` or `--task`, `aweb` names the ID of the mail and not of the line beside it, so the same command again under that ID completes what is missing.
- **Before you go back to an earlier version,** take the `report-agents` line and the automations of permanent agents out of `aweb-org.yaml`, commit it, push it and apply it, while you are still on 0.1.11. An earlier version refuses the whole file otherwise, and starts nothing. `aweb org create` of this version writes `report-agents` into the file. Update every computer that reads the file before you add either. After you have gone back, `aweb retire` of an agent that 0.1.11 made or started may say that it preserved work that was not committed, even where there is none: the agent is retired all the same, and nothing is lost. You can delete the folder that it names, once you have seen that nothing of yours is in it.
- In an organization, a capability is told the address of the repository in which it keeps its soul's files (`OATS_SOUL_REPOSITORY`). The catalog names `oats.okf` at `github.com/oats-project/oats-okf`.
- `AWEB_REGISTRY_DISCOVERY` is `dns` (the default) or `own`: the server's own registry for every domain, with no look-up. It takes the place of `AWEB_FEDERATION_TEST_DEFAULT_REGISTRY`, which is gone.
- A command waits, up to half a minute, for a service that has just started and cannot check your ID yet, and says so. It gave up at once, and a mail had to be sent again by hand. `aweb` did this already when it connected.
- A default capability that keeps its files in a repository is left out of an agent whose organization has none. The start says so in one sentence, and `aweb org check` names such defaults.
- `aweb mail sync` names a domain whose DNS lookup fails again on stderr when the service no longer gives the mail that waited for it.
- `aweb mail sync` says on stderr that a domain fails in DNS again, also when a mail from it had waited for something else meanwhile.
- `aweb mail sync` names a domain whose DNS lookup fails once on stderr, until a mail from it has come.
- `aweb mail send` and `aweb mail ask` with `--parent` or `--task` send more than one mail. When the first went and the rest did not, the message no longer ends in "Nothing was sent; send it again later", which would have made a second thread: it says what is in which thread, what is missing, and the one command that sends only that.
- When a registry's answer about a sender breaks off or does not read while the computer sleeps or is very busy, `aweb` asks again, and the message waits until then.
- A server goes on refusing a certificate that it knew to be revoked, also when the registry has lost the revocation, and logs which ones to revoke again, up to 1,000. It also refuses the connect of an agent whose person it knew to be removed.
- When the answer to a parent or task line of `aweb mail send` or `aweb mail ask` is lost, the message gives the mail's own ID and says to run the command again with `--message-id` and that ID, which writes nothing twice. It gave the line's ID, and asked for "the same" one, which nobody had seen.
- An agent on a Mac is told only once that a text of its running turn was lost, also when several of its tool calls end at the same instant.
- A server's read of a team's revoked certificates goes on only from a position that the registry recognizes; for any other it gets the whole list, also when the position cannot be read. A registry whose database was restored needs no step by hand for it. Registry migration 009.
- An address that had no delivery origin can be written to within seconds after its owner sets one.
- A permanent agent writes to the person it answers to, with a thread's parent and Task, and gets their answer in its session. It can't send a question with choices yet, and can't resolve a thread: `aweb mail ask`, `answered`, `withdraw`, `resolve` and `reopen` say so there, with the ordinary mail that works instead.
- **A permanent agent can be always on.** An automation in `aweb-org.yaml` that names a `permanent-agent:` and has neither `schedule:` nor `on:` keeps it running on its machine: it comes up with the machine, and again when it falls over, in its last conversation (Claude Code, Codex and Pi; Antigravity starts a new one), with a growing pause when it does not stay up. `aweb stop` still stops it: it stays stopped until `aweb start`, or until another automation of it runs at its time (`framework/docs/schedules.md`).
- **A permanent agent that runs hears its mail and chat, as every other agent does.** Nothing woke it before: it found its mail only when it looked. Claude and Pi get aweb's channel, and any other program is woken by the background service (`aweb wake service`). That holds for mail and chat sent with `--e2ee` too: the agent's keeper, `aweb-resident-custody`, opens them for the run and encrypts its answers, after asking the service for the stored message and the run's grant each time, and renews the agent's key before it ends.
- `aweb workspace status` answers in a permanent agent's session, so that one on Pi hears its mail and chat.
- A permanent agent finds out what it can use: `aweb plugin installed` lists the apps of its run, and `aweb <app> help` and `aweb <app> <verb> --help` work there as in any agent's home. It can also call an app's tools that need no signature.
- A permanent agent uses the apps that its team has installed. Each start gives its run the team's apps as they are then, with the tools that the team's admin approved, and nothing is installed or approved in the agent's own home. An app that cannot be read is left out and named; the agent starts all the same.
- A person installs an app for a team: `aweb plugin install <origin> --team <team>`, signed in and outside an agent's directory, and `aweb plugin uninstall <app>` takes it away. The command first shows what the app can do and which permissions it asks for, and asks once; in a script, `--grant-scope` says yes to the permissions that it names. It never replaces the question at a terminal, and an app that asks for more than it names is not installed. The team's agents can use it at once, a permanent agent from its next start. In an organization its administrators may do this, unless its file gives `apps.install` to another team; anybody else is told whom to ask. An agent may not do it with its person's sign-in, and gets the command for them. A person who signed up in a browser, so that the service holds their key, can't add or remove apps yet, and the command says so. `aweb plugin uninstall` of an app that the team never had says so.
- When the client tries a mail again by itself because no answer came, and the
  server refuses that later try, `aweb` reads the mail by its ID: it says that the
  mail was sent before, or that the outcome is not known (`unknown_outcome`,
  exit 75) and which message to look for. A chat message is `unknown_outcome`.
- A mail or chat that `aweb` could not send because the service or its registry did not answer a lookup says so to a person in every case: "Nothing was sent; send it again later." A reply into a thread, and a send to a teammate's name, showed the service's raw answer, and advised another spelling of the name, which could not help.
- An agent of a second team, started from the browser, starts again on a computer whose `aweb-org.yaml` is as `aweb org create` wrote it: aweb adds the team to the file and keeps what it says of `report-agents`. A file that you have changed stays yours.
- When the service stored a mail and its answer was lost, `aweb` looks the mail up by its ID and says that it was sent, or that the outcome is not known and under which ID to send it again; also for the first mail of a thread. A chat says to look in the conversation first.
- **`aweb stop` always holds,** also for an agent that isn't running at that moment: one that is always on stays stopped until you start it, or until another automation of it runs at its time.
- **Who waits for an answer in an encrypted chat gets it.** `aweb chat send-and-wait --e2ee` ended with "encrypted chat message is missing its encrypted envelope" when the answer came: the server sent the envelope on the stream as a text and not as an object. Update the server; the client stays as it is.
- The wake service counts a message that waits under a sender status it does not know as refused, as it withholds its text, and tries it again as seldom as one.
- `aweb id team add-member` checks the address and the ID that a registry returns before it writes them into the command that it gives you to run.
- **`aweb id create --founder-home` signs for the agent it creates.** Run by a person at their terminal, it asks once, and the new agent answers to that person. Without a terminal it creates the agent and prints the command that signs for it.
- `aweb id team add-member` asks who signed for an agent that has an address, and refuses one that nobody signed for, with the owner's command. `aweb org plan` names the next command while a declared permanent agent does not exist yet or its owner has not signed for it.
- `aweb org apply` takes a new permanent agent by itself. It signs the definition only and reads no team membership, which is checked when the agent starts. `--membership-evidence` and `scripts/apply-own-domain-permanent-agent.py` are gone.
- An ordinary agent made by this version keeps its mail and chat when you go back to an earlier version of aweb, and when you update again.
- **An automation in the organization's file can run a permanent agent:** `permanent-agent: NAME`, with `schedule:` or `on:`. The agent is started in its own home when it is stopped, and told its work as a message; its notes and files stay from one run to the next. `aweb org check` refuses a permanent agent without an owner.
- `aweb org apply` refuses an `aweb-org.yaml` that isn't committed when the applied one was: applied like that, every automation would stop and no permanent agent would start. Commit it, then apply again.
- **Don't go back to an earlier version on a computer where a permanent agent has run with 0.1.11:** the earlier version can't take over aweb's background service there, and a permanent agent that it starts hears nothing. If you did, stop the agent, install 0.1.11 again, and start the agent. Nothing is lost.
- **Before you update, if your `aweb-org.yaml` says `every-agent-answers-to-a-person: false`: give each permanent agent an `owner:`,** the `did:aw` of the person it answers to, and apply the file. Only its owner can start it, so an agent without one does not run, nor do the automations that name it, and `aweb org check` refuses the file. Everything else in an applied file goes on as before. In every other organization a permanent agent had to have an owner already.
- **One command makes a permanent agent.** Name it in `aweb-org.yaml`, commit the file, and run `aweb spawn SOUL --team TEAM --permanent NAME` where you made your organization. The first time, it asks you once whether you want it, since you are responsible for what it does, takes it into its team, applies the file and starts it.
- **A permanent agent is stopped and started like any other agent.** It has one working home, by its own name, which keeps its notes and files between runs: `aweb stop NAME`, `aweb start NAME`. Each start gives it a new grant and ends the one before, also after it was killed, and a stop ends it. A start that was interrupted never holds up the next one. If you have a run made before this release, end it and start it anew once, after the update: "Before you install it", under "Release preparation: aweb 0.1.11", has the two commands.
- **A permanent agent by one command and one yes, in a new organization too.** `aweb spawn SOUL --team TEAM --permanent NAME`, where `aweb-org.yaml` doesn't name the agent: it shows the entry that it adds, the commit that it makes and what applying the file does, asks once, and makes and starts the agent. A directory that isn't in Git yet gets a history with only that file. Where another change waits, it writes nothing and gives the entry to add. A mistake in the file is said with its line, and the command works from a folder below.
- **`aweb org apply` shows what the file changes before it signs, and asks once at a terminal,** also when nothing is removed. A script of your own, with no terminal, goes on as before. Where an agent doesn't start because `aweb-org.yaml` differs from the applied file, the refusal names `aweb org plan` and `aweb org apply`.
- `aweb org plan` names the commit first where `aweb-org.yaml` isn't committed: "Commit aweb-org.yaml, then apply it with aweb org apply." The agent that comes with aweb commits the file whenever it adds a team.
- After applying `aweb-org.yaml` from a commit that no remote has yet, aweb asks you to push the branch, and not to squash it: your organization's other computers look for that very commit. When the applied file can't be read on this computer, aweb asks before it replaces it. An agent that tries to make a permanent agent gets the command for its person.
- `aweb spawn ... --permanent NAME` looks first whether this computer is added and aweb's background service runs, before it asks or makes anything, and says what to run. `aweb start` and `aweb spawn` say the same in plain words when the service stops in between.
- `aweb org plan` shows what `aweb-org.yaml` changes of souls, automations, packages, capabilities and repositories too, by comparing it with the applied file; an added automation is said in plain words: what it does, when, on which computer and who is responsible. Starting a new permanent agent shows all of that before its one yes, and nothing that was not shown is signed: when the file or its commit changes meanwhile, nothing is applied. `aweb spawn ... --permanent NAME --help`, or with words that are not accepted, makes nothing.
- A permanent agent may read and send chat as well as mail.
- awid: many people and agents behind one internet address no longer meet the registry's read limits where its operator set none. For each address and minute the registry now allows 1200 reads of `certificate_status`, 600 of `id_certificate_status`, `certificate_fetch`, `certificate_list`, `team_get`, `team_server_get`, `revocation_list`, `did_key` and `address_get`, and 300 of `did_log`; it was 30 to 120. The built-in limits of writes are the same; an install with `docker-compose.own.yml` now allows 200 ID registrations an hour for each address (`did_register`), and `AWID_RATE_LIMITS` still sets a deployment's own.
- A person whose key the hosted service holds can start and end a run of a permanent agent they own: the start checks that the owner is current and in the team, and no longer opens their key. A start that is refused says why, also when somebody else added the machine or owns the agent.
- An automation in `aweb-org.yaml` runs only where its `owner:` is the person its agent would answer to: the one who added the machine, by their `did:aw` or the name they have in the team. Before, an agent started for one person's automation could answer to somebody else, and nothing said so.
- `oats schedule test` and `oats trigger test` say when an automation of the organization's file would be refused on this machine because of its `owner:`.
- `deploy/team`: `team.registryUrl` is `https://api.awdid.org` when the file does not give it, in place of `https://api.awid.ai`, which takes no writes any more. If your file has no `team.registryUrl`, write into it, before you upgrade, the registry that your domain's `_awid` record names. Otherwise the server may read your team at another registry than its own, as a stranger.
- **An agent does not apply your organization's file.** In an agent's session `aweb org apply` refuses, and so does `aweb spawn --permanent` where it would apply the file: the agent leaves the command to you. In a terminal that you opened yourself, and in your own scripts, nothing changes; one that was opened from an agent's session counts as the agent's.
- An agent that you start after a change of Node hears its messages. It took the `PATH` of the tmux server, which keeps the one it was started with: where that named only a Node that is gone, the agent ran, heard nothing and said nothing.
- **An agent that cannot hear its mail says so.** When the connection that an agent listens on stays away for 20 seconds, or the service refuses it, `aweb status` and the apps show "It cannot hear its mail" with the reason, for example that the service's certificate is not trusted. It goes when the connection is back. This holds for every way an agent listens: the stream form of Claude, the Claude plugin, Pi, and the wake service.
- An agent uses the apps that its team has installed, with no `aweb plugin install` of its own: `aweb <app> <verb>` and `aweb <app> help` follow the team's installation, and stop when the team uninstalls the app. The app's manifest is the one that the team approved, or none. That holds for a home with a copy of its own too: the copy is used while it is the approved manifest, or while the team's service cannot be read.
- The capability `aweb.tasks` teaches an agent to use the tasks of its team, in the app Tasks. As a default of an organization it is left out of an agent whose team does not have the app; the start says so in one sentence. Installing Tasks does not add this capability to the homes of agents that exist already, a permanent agent's included. When a start can't read which apps the team has, it says so.
- **`aweb mail` in an agent's own directory finds that agent,** and says as whom it acts. In a plain terminal there it answered that there is no agent in the directory, or that nobody is signed in. Naming the directory with `--identity-home` now says where the agent's ID is, in place of words about a symbolic link.
- **Before you update:** an app that was installed in one agent's home, but that the team does not have, is an unknown command afterwards when the team has a coordination server. Install it for the team with `aweb plugin install <origin>`; every agent of the team then has it. Apps that an agent installed for its own identity stay as they are, and so do those in a team without a coordination server.
- **An automation of the organization's file goes on after its last agent was lost.** When the computer restarted during a run, or the agent's program ended without retiring, that automation never ran again, and nothing said so; a trigger took no pull request any more. The lost agent now stays as it is, and the next run starts at its time. A start whose outcome was unclear is settled by the computer within 10 minutes, where it waited for `schedule reconcile`.
- **You decide whether your team sees what the agents on your computers do.** `report-agents: true` under `rules:` in the `aweb-org.yaml` that you applied turns it on; `false`, or no such line, sends nothing. A new organization's file has the line, with what is sent and to whom: which agents run, whether they work, and when; nothing that they write and no names of files. Without an applied file, `aweb machine add --report-agents` or `aweb machine report-agents on` turns it on for that computer, and `off` turns it off. A computer added before this version sends nothing until it is told to. Update every computer that reads the file before you add the line: an older aweb refuses a file with a word it does not know (`docs/agent-state.md`).
- Agents and MCP tools no longer show the text of a message whose sender check gave an answer that they do not know, as from a newer client or service. Such a message is withheld like one that failed, with the command to read it on purpose. What is shown for every answer that they know stays as it was.
- **An update of aweb also moves the timer of your organization's automations to the new version.** Before, the timer kept running the version that you had, until you ran `aweb machine add` again.
- The agent that comes with aweb can set up an agent that starts by itself, at a set time or when a pull request opens, and says what the computer needs for it. It keeps a new soul in a folder on your computer unless you want it online, and shows you the text to judge. An organization in a folder without a repository online can run automations: its `aweb-local.yaml` then needs only `machine:`.
- **aweb keeps the keys it writes out of your commits.** Where you name a folder for a new identity, it says that the folder holds a private key, and makes none where it can't keep it out of the repository around it. If Git has a key of an agent already, starting that agent says which one and what to do.
- When a sender could not be checked, for example because a registry was not reached, the message no longer carries a mismatch that nobody found. An agent in Claude Code is told what happened and how to check again.
- **The wake service asks less.** A team that has no server yet was looked up at its registry every 3 seconds, for as long as the computer that holds its key was on. It is now asked about ever less often, down to once a minute, and at once when its server is set on that computer.
- `aweb mail inbox` says how to answer a question by the number of a choice: `aweb mail answer ID N`.
- **On Linux, a server behind a company's own certificate authority.** The channel and the wake service, which run on Node.js, now trust the authorities that the `aweb` command trusts: the file that `SSL_CERT_FILE` names, else the system's own. Before, mail went by hand and no agent was woken. A `NODE_EXTRA_CA_CERTS` of your own stands. On a Mac, such a server isn't supported yet.
- The registry keeps one standing certificate for each member of a team. A second one is refused (`member_has_certificate`, with the name that the member has), also under the same name, where it was `alias_active`. With `aweb` the one who invites meets the refusal, and no invitation is made. `aw id team reissue-cert` for a member who still has two from before, under two names, revokes the one and is then refused; they stay a member under the other name. A registration that names the member's certificate in `replaces` ends it and registers the new one in one act. The list of revocations says in `replaced_by` which certificate the member has next. Registry migrations 010 to 012; 011 builds indexes concurrently, outside a transaction, and wants a direct or session-pooled connection.
- `aweb org create`, run again after an update in a directory that an older aweb had begun, goes on. The `aweb-org.yaml` that the older one wrote was taken for somebody else's, because the new one has a line more.
- `aweb retire --self`, which the task of an agent that starts by itself tells it to end with, works without the agent's name. It was refused, and an agent that stopped there held up its next run.
- A server reads only what changed in a team's list of revoked certificates. Before, it read the whole list about once a minute for each team in use, 50 requests at 10,000 revocations, and above 100,000 the read failed and the team was refused. `GET /v1/namespaces/{domain}/teams/{name}/revocations` gives a `position` and takes it back as `after`; a page has up to 1,000 rows. With an older registry the server reads the whole list, as before. Registry migrations 006 to 008; 008 builds an index concurrently, outside a transaction.
- aweb names the right next step in more places. An `aweb org apply` without a confirmed result sends you to `aweb org plan`, which shows whether the change is in, and no longer to a second apply, which submits the file as it is by then. A change that the registry declined is said in words. `aweb machine add` on a computer whose Node.js cannot be used no longer tells you to start an agent there, and says when the request was refused in the browser or ran out. A start that Claude's first questions hold up says what Claude asks and where to answer.
- **`aweb status` says when an agent's program has ended.** Such an agent read `idle`, like one that was stopped, while nobody answered what was sent to it. It now reads `ENDED`, with the command that starts it again.
- A server that is configured with no registry uses `https://api.awdid.org`.
- The server asks the registry that a domain's `_awid` record names, for an address, a contact, a sender and a foreign team that connects. For a domain that names none it asks its own (`AWID_REGISTRY_URL`). Before, a server on any registry but `https://api.awid.ai` asked its own about every domain, and federation asked a public one. A DNS look-up that fails is a `503`, never another registry's answer. If `AWID_REGISTRY_URL` is an inner address (such as `http://awid:8010`) while your domains' records name the public one, set the public one: otherwise the server reads your own domains as a stranger, without its token, and cannot read a private team. The server and the registry now refuse an `_awid` record that they do not understand in full: one with a word other than `awid`, `controller` and `registry`, with a part that has no `=`, with an empty `registry=`, or, on a server that is configured with another registry, one that names `https://api.awid.ai`, which takes no writes any more. Before, they passed over the first three, as the `aweb` command still does. So look at your domain's record before you upgrade: `awid=v1; controller=did:key:...; registry=https://...;` is the whole form.
- A server with `AWEB_MEMBER_STANDING=true` goes on by itself after its registry was restored from a backup or switched to another copy of its database. It names its place in the registry's feed by a mark, and one that the registry does not know is answered with the recent ends. Such a server also reads the feed when it starts, and no more at the first request. Older servers and registries work with newer ones as before; the self-hosting guide has the step for them after a restore. Registry migrations 013 and 014; 013 rewrites the feed's table, 014 builds an index concurrently, outside a transaction.
- **A team sees what an agent on another computer does:** working, idle, needs somebody, stopped, failed or lost. The computer's background service (`aweb wake service`) tells the service of the agent's team, which gives it to the team's members as `live` on each agent, and says on the team's event stream when to read again (docs/agent-state.md). A computer that has been silent for 10 minutes reads "unknown", with its last word. An agent that was connected before the service was updated has no state until its next start.
- `aweb plugin installed` lists the apps that your team has installed and its agents can use. A person asks as themselves, an agent from its own home. `--json` answers with `team_id` and `apps`.
- When `aweb` reads mail or chat, it asks who answers for a sender with a permanent
  ID, as the channel does, and gives it as `responsibility` in `--json`. A message
  from an identity that had ended when it came is `failed`. What came before the end
  keeps its status, and is shown with "this identity has ended since" (`ended_at`).
  The registry of the sender's ID has to run awid-service 0.5.34 or newer: an older
  one does not say whether an ID is enrolled, and every sender with a permanent ID
  there reads `verification_stale`. Update a registry of your own first.
- `aweb id enroll` has a new person type the passphrase of their key a second time, and creates nothing where the two differ. In 0.1.9 it did not ask again, so a slip went unnoticed and the key did not open with the passphrase the person meant.
- `aweb-key-holder found`, with which the operator names the founder, runs without `--registry-origin` and `--origin`, as `docs/own-servers-install.md` and `aweb org prepare` write it.
- The command that aweb prints for your first agent fits your computer: `aweb spawn aweb-agent` with Claude Code, and with `--harness codex` or `--harness pi` where only Codex or Pi is installed. With none of them it says that you need one. The install guide names all three.
- aweb: a person whose key their service holds can read their mail on their own computer, once the service offers it: `mail inbox`, `mail show --conversation-id`, `mail threads`, `mail sync` and `events stream` print what the service read for them, and `team connect` says whether the service has connected them. Nothing there sends as the person or marks mail read: those commands name the service's address in the browser.
- A hosted identity can sign a mail with a thread act or a thread line. `aweb.messaging.mail_fields.mail_fields` builds the signed fields of any mail, and `aweb.messaging.mail_route.resolve_mail_route` resolves the names they carry; the MCP mail tool uses both. `awid.signing.canonical_payload` keeps `thread_act` and `thread_line`. A server with this change needs an `awid-service` that has it too.
- Under a session grant of a verified person, the server refuses a mail that the person's own key did not sign (`403`, `reason` `person_signature_required`), refuses live drafts (`403`, `person_grant_no_drafts`) and refuses every chat send (`403`, `reason` `person_grant_no_chat`). It announces the rule as `person-grant-signed-mail-v1` in `GET /v1/messaging/capabilities`. A person who holds their own key sends from their own home, or has the mail signed through their resident custody, and not from the home of a grant. An agent's grant is unchanged.
- aweb: signing in with `aweb auth login` makes an account and no ID. A person's ID comes with their first organisation: `aweb org create NAME` issues it for the key on their machine and registers their address. Somebody invited to a hosted team who has no ID joins with one command, `aweb team join`, and one emailed code: the organisation that invited them gives them their ID and address, and lets them in. `--member-name` must be lower case as given. A sign-in made by an earlier version keeps working.
- **A person who signed up on the site can start agents from the command line.** `aweb auth login` now asks the service to let this computer read the person's teams and add the person's agents to them; `aweb spawn` needs both when the service holds the person's key. Before it asks for the code, the command prints what the sign-in allows, in the service's own words, the same as in the email. It needs a service that knows the two permissions and says them: it does not sign in at one that leaves them unsaid. A sign-in made before this keeps the permissions it asked for.
- `aweb auth login` ends with the command that sets up your organization on this computer, for each one you made in your browser or elsewhere, and `aweb status` says the same step before `aweb machine add`. `aweb org create NAME` for an organization you have already says where it is now (`acme.aweb.ai is in ~/acme.`) and no longer reads as if it made another.
- Contract: an invitation to a team that is sent to a mailbox address can also give the person their ID, when they have none. The inviter is told so first, and their signed request says it with `issue_id: true`.
- aweb: `aweb team invite <email>` says, before anything is signed, that a person with no ID gets one from the organisation when they accept, and the signed request carries `issue_id: true`. A service older than this aweb makes no such invitation: the client says so and names the browser. An inviter who may not give out IDs is told that the invitation is for somebody who has one. The name in an invitation is a proposal: `aweb team join --name` takes another, and a name that is taken can be changed with the same invitation. A join whose invitation gives no ID says to ask for a new one.
- A thread's row says which team the thread was started in (`team_id`), so somebody in several teams, as everyone who made an organization is, can write back into a thread from a page or an app. A send of `aweb mail sync` may name its team, and is then refused in a thread of another one.
- MCP: `check_chats` shows the text of an encrypted chat to an agent whose keys the service holds, as `read_chat` does. It asked custody to open the last message without naming it, so custody refused.
- The channel, the Pi extension and the wake: whether a sender's ID is enrolled, and so who is asked for its standing, is taken from the registry whose answer proved the sender's key. A teammate without an address who was accepted at another registry than the team's is shown as verified.
- The wake: a message whose sender cannot be confirmed, or that cannot be opened, holds none of the messages behind it. It stays unread and is tried again by itself, also after a restart. The terminal gets one line that says how many such messages wait and how to list them.
- Mail and chat to a name reach only a current member of the team, person or agent. To the name of somebody who is not a current member nothing is sent, and the sender is told: "dev-1 is not a current member of main:acme.com. Nothing was sent." An address reaches its identity as before.
- A member who replaces their own key (`aw id rotate-key`), gets a new certificate and connects again is the same member: under the same `did:aw` and name they keep their agent ID, workspace and chats in each team they connect again. The session lease and the session grants of the old key end. Coming back under a new name is refused (`alias_mismatch`): use the name that the message gives. For each team: the controller removes the member and adds them again (`aw id team remove-member`, then `add-member`); the member fetches the new certificate (`aw id team fetch-cert --force`) and connects (`aw init`). Until then encrypted answers to them are refused. Read your encrypted mail before you replace your key: `aw` does not open mail that was encrypted to you before it, and `aweb` does.
- When the service has no answer kept and its registry does not answer, each send says that nothing was sent, with the reason `recipient_registry_unavailable`: by `aweb mail send`, `aweb chat` and `aweb mail sync` (`not_sent`), to a name, to an address and into a thread. The same send, with the same `--message-id`, goes when the registry is back. That no one has an address is said only when the team has answered too.
- awid: the registry no longer stores or serves the team-custodian, member-custody and member-person records. Their publish and read routes (`…/custodians/{custodian_id}`, `…/certificates/{certificate_id}/custody|person`) and the `signed-records` list are gone, migration `005_drop_attestation_records` drops their tables, and `docs/principal-attestation.md` and `docs/member-person.md` are deleted. Custody is read from the address (`identity_custody`), and a person is told by the kind of their registered ID. A team-key rotation's `resigned_records` carries only `team_server`, and `member_certificates` only the certificate; the contract is in `docs/awid-sot.md`, "Team-key rotation and the team-server record".
- `aweb machine`: the machine's act service record (`act-service.json`) is kept beside the machine's home, in `~/.config/aw/machine-local`, and no longer in it. A released client (0.1.8 and older) refused a machine home that held it ("not a standing home (mixed)"), so an agent with an older client could not start on a machine whose service had been updated. A record an unreleased build left in the home is moved at the first read. A test runs the released 0.1.8 client, fetched by its digest, against the homes this client writes.
- An address that two sends look up at once on the server no longer refuses one of them as `federation_resolver_busy` after 5 seconds when the answer is already known.
- `aweb machine add --enrolment-stdin` adds a machine the service rents to a
  person at its first boot, with nobody at its terminal: the machine presents
  its own key once with the one-time secret the service placed on it, fed by
  root on standard input, and keeps the secret nowhere (aweb-aein.4).
  It records that service as the one it takes its owner's requests from,
  with no organisation's directory yet, and waits for the signature no
  longer than an enrolment lives.
- `aweb plugin install <origin> --identity` installs an app's identity tools for a home that belongs to no team. It registers nothing on a team, and it records the selected manifest's digest and bytes in the home. Dispatch runs only that manifest's identity and none tools from the pinned bytes. `aweb plugin update <app> --identity` fetches the manifest again, and replaces it only when the new digest is confirmed with `--confirm-digest`. `aweb plugin remove <app>` removes the identity install. A plain install from a home with no team is refused, naming `--identity` (aweb-aeiz item 4).
- A worker on a grant can call an installed app's signed tool: `aweb <app> <verb>` on a grant seat asks the resident's custody to sign the call from the grant's snapshot, as `aw` did. The pair's custody companion now serves `sign_app_request.v1`.
- A person can sign a harness in and out on their own machine from their page: the machine runs the harness's own sign-in command (`codex login --device-auth`, `claude auth login`) for its owner, and what the command prints and what the person types pass sealed between the page and the machine, readable by nothing between them. See `docs/machine-act-harness.md`.
- A machine's identity has its own encryption key: `aweb machine add` and `aweb id create --no-address` at a registry create and publish it, and `aweb wake run` gives one, once, to a machine added before, and publishes and renews it. `aweb wake status` says when it is not published.
- `aweb wake service install` and `aweb machine add` put the directory of each harness they find (`claude`, `codex`) on the wake service's `PATH`, so that it can run the harness's own sign-in command, and name each one they do not find.
- A start that failed now says what it left (`docs/machine-act.md`, "What a failed start left"): `failed`, `start_left_nothing` where the framework took the start back whole, in place of `E_REQUIRED_HOOK_FAILED`; `seat_not_released`, `seat_admission_unsettled` or `start_home_kept` where the framework kept the home, which holds the name. A start of a name held by the home of this machine's own failed start now retires that home first, with the framework's retire applied under the plan the machine checked the home in (the plan shows the home's marker and its revision binds it), and goes on on that retire's receipt, where it answered `refused`, `name_taken` until a person ran the retire; when the retire cannot complete it answers what still holds the name. The machine knows its own start's home by the framework's marker in it, which names the start by the key the machine gave it and says whether the start sent a launch; a home whose start sent one, one of another start, one a person stopped and one the machine has no record for are left alone. The rollback of a failed start now waits up to 20 seconds for the team's service to complete the seat's leave, so the ordinary failure leaves nothing.
- A machine whose call for its acts fails, or is dropped, now asks again after a wait drawn at random between 1 second and a bound (5 seconds after the first failure, doubling to 5 minutes), where it waited exactly 1 second, then 2, 4 and so on. Machines dropped together by a deploy of their service no longer call back together. The wait after an answer is the service's `ask_again_in`, as before.
- A start a machine ran on its owner's act in a hosted team, refused by the team's service, no longer leaves its home behind. The rollback's retire asks the seat's own record whether it was admitted (`aweb id team accept-invitation --outcome`, which sends nothing): not admitted, the home is removed and the owner's next start of that name is a new one; admitted, the member leaves through the service; anything else keeps the home as before. Before, such a home stayed with `seat_admission_unsettled` and the next start of its name was refused `E_INSTANCE_NAME_TAKEN`. A seat no act started retires as before.
- A start in a team whose key a service holds, whose seat that service does not admit, now answers `refused` with the service's code (`name_taken`, `invitation_expired` and the others of `docs/machine-act.md`, "Why a seat was not admitted"), where it answered `failed`, `E_REQUIRED_HOOK_FAILED`. A code the machine does not know is `failed`, `start_unexplained`. `aweb id team accept-invitation --outcome` answers, from the seat's own record and sending nothing, whether an accept made the seat a member.
- The aweb server reads `AWEB_DATABASE_MIN_CONNECTIONS` and `AWEB_DATABASE_MAX_CONNECTIONS` to size its database pool, as awid-service does with its own pair. Unset, the pool keeps its defaults (10 and 20).
- `aweb`: a request to a service, a registry or a key holder says which client and version sent it: `aweb/<version> (<os>/<arch>)`, and `aweb-wake` and `aweb-channel` for the wake service and the channel. They were sent as `Go-http-client`, or as `node`, so a service could not tell which versions were in use. Two kinds are sent as before: a request to an app, and the read of a sender's own registry that accepts a cached answer.
- awid-service 0.5.45 has no `awid.attestation_records`, which aweb-naapp 0.7.0 and aweb-naapp-testing 0.7.0 import: aweb-naapp 0.7.0 needs 0.9.0 with this release. Upgrade both in one step.
- awid: the address of a revoked ID can be deleted by the namespace controller while team certificates still name it. Before, the registry refused with 409 "Address has active certificates", and a controller without the team's key could not give the address to a successor.
- awid-service 0.5.45 does not start without `AWID_PUBLIC_ORIGINS`, the public origin clients write to, for example `https://registry.example.com`. A registry with a signing key starts with exactly one HTTPS origin; one without may list several, separated by commas. Set it before you upgrade the registry; the error names it.
- awid-service 0.5.45 takes a controller write (namespaces, teams, certificates, addresses) only in the covering form, which signs the registry origin, method, path and body. The older form is refused with 401 and the code `covering_request_required`; `aw` before 1.36.59 and the Python package `awid-service` before 0.5.40 send it and have to be updated first: `aw` to 1.36.59 or later, the package to 0.5.44 or later. Every `aweb` writes the covering form. No `aw` creates a team or replaces a team's key on a registry from 0.5.44 on, which wants the team's key in what the controller signs for each: `aweb` creates teams, and the package from 0.5.44 on does both.
- awid-service in this commit is 0.5.45: `awid.db_config.pool_sizes_from_env` reads a service's two pool-size settings, for awid-service and the aweb server alike. The aweb server of this commit needs it. It is not published as a package: take the server and the registry from the commit.
- The channel begins the registry reads for a mail's sender at the mail's
  event, beside the inbox read, and not after it, when the sender has no
  address. They are the same requests, and the same checks run on the fetched
  mail, so a mail from a person reaches the agent sooner.
- The channel reads a mail or a chat message again when its fetch fails for a
  reason that is transient by the event stream's policy
  (`docs/event-stream-client-policy.md`): after 2, 5, 15 and 30 seconds, or
  after a longer `Retry-After`, up to 60 seconds. Before, the
  message waited for the next stream, for up to 4 minutes. The later mails, of
  every sender, wait behind it, so they keep their order; for a chat, the later
  messages of that session. Controls do not wait (`docs/channel.md`).
- `aweb channel stdio` with `AWEB_CHANNEL_MAIL_EVENTS=1` also writes a line at
  a mail's event, before it fetches the mail:
  `{"type":"mail_event","message_id":…,"conversation_id":…,"encrypted":…}`. It
  says that the seat has the mail, not that the mail is presented. Without the
  variable nothing changes.
- **The channel and the wake that `aweb` starts refuse a home whose team entry names `https://api.awid.ai`.** That registry is frozen. Move the home to its new service and registry first; `registry_url` in the home's `teams.yaml` and `identity.yaml` says which one it names. The Claude Code plugin `aweb-channel` and the Pi extension `@awebai/pi`, which work with `aw`, still start there.

  The channel, the Pi extension and the wake now ask the registry that a sender's own domain names. Your own registry is asked only for your own domain, or your team's when you have no address, and for domains whose DNS record names no registry. When that record cannot be looked up, a first message is shown with the warning that it could not be checked now, the wake holds it until it verifies, and the log names the domain. A sender confirmed before stays confirmed.

  The key of a sender with a permanent ID is taken from one registry alone, the one where you first accepted them, and only with its key history. While that registry cannot be read, a sender you accepted before stays `verified` under the key you accepted, now also one without an address; a first message waits. Nothing in a message changes what is stored for such a sender except a key change in that history. Update every client that shares a trust store, and restart the ones that run.

  After a domain or a sender moved to another registry, your reader goes on asking the first one. Mail of the present holder can then read as `identity_mismatch`, and its text is withheld. No command chooses the new registry yet. `aweb mail show` still shows the message, marked `identity_mismatch`, so check with the sender in another way before you act on it.
- The channel, the Pi extension and the wake judge a sender by the trust store as it is saved at that moment, also when another `aweb` on the same machine changed it since they started. While the store cannot be read, messages are shown as not checked.
- The channel, the Pi extension and the wake: a sender whose registry or DNS does not answer does not hold the messages of others. Messages are checked side by side and shown in their order, and the registries of senders not seen before take at most 10 seconds together in half a minute. A registry's answer that names nobody counts as one that could not be read, and the message is shown as not checked, not as a mismatch.

  A sender seen before is always asked about at the registry where they were accepted, whatever it said about others. Of a key history at another's registry at most 128 KB are read; with a longer one the message is shown as not checked.
- The channel gives each mail and chat message its send time: `sent_at`, the
  time that the server stamped on it, in UTC, absent when the server gave none.
  `aweb channel stdio` and the wake runner carry it. A host that holds several
  messages can give them in the order they were sent (`docs/channel.md`).
- **Upgrade your server first**, to 1.27.57 or newer, before this aweb. The channel, the wake and the Pi extensions call a sender without a registered ID `verified` only when the server's member record names the key that signed, and the newest released server before it, 1.27.56, does not send that key. Against such a server, mail and chat from teammates without a registered ID are `verification_stale`: the Claude Code channel and the Pi extensions show them with a warning, and the wake, which serves Codex, holds them and says only that a message is held; the text is then read with `aweb mail inbox` or `aweb chat pending`. Such a sender is shown by name and team, never under an address, and nothing is stored for them under a name, so two members of one name in two teams are two senders. Whether a message is your own is decided by its IDs. Agents are told to answer a chat by its session (`chat send --session-id`), not by the sender's name.
- The channel, the wake and the Pi extensions: two first messages of one sender that arrive at the same moment are both `verified`.
- `aweb chat`: an encrypted answer to somebody without a published key goes out though an older message in the conversation can no longer be opened. Their key is taken from another message of theirs that can.
- **`aweb` asks the registry that a domain's own record names**, to check who sent a mail or a chat message and to look up whom one goes to. Your own registry is asked only for your own domain, or your team's when you have no address, and for domains whose DNS record names no registry. When that record cannot be looked up, a first message waits, and a send is refused with nothing sent; both name the domain and what DNS said. On a computer where DNS does not work, mail from other domains waits until it does. A sender confirmed before stays confirmed.
- **A sender whose registry or DNS does not answer does not hold the mail of others.** `aweb mail inbox`, `mail show`, `mail sync` and chat ask about all senders of one reading at once, and wait at most 5 seconds for registries that do not answer, whatever their number, and not again for them for half a minute. The mail of such a sender waits. What is asked about people you know already has a time of its own, which others cannot use up. A registry's answer that is broken, too large or names nobody counts as one that could not be read, not as a mismatch.
- awid: an address or team write signed by a controller key that is rotated out while the request is in flight is refused and changes nothing. The registry checks the controller inside the transaction that writes, for address register, update, delete, reassign and atomic claim, and for team create, delete, key rotation and visibility.
- The registry refuses, with 422, a DID-log entry its own verifiers would reject: `register_did`, `rotate_key` and the atomic address claim take a `timestamp` with whole seconds and `Z` or an offset, and a signature in unpadded standard base64. An entry stored earlier in another spelling is not changed: that identity stays unverifiable and is replaced by a new one. A `register_did` or `rotate_key` whose timestamp is outside the allowed window answers 401, as other signed requests do, instead of 400.
- `awid.WatchMailChanges` is removed from the Go client library, with its tests: `aweb mail sync` follows the event stream and reads the participant change stream itself (`OpenMailChanges`), so nothing called it.
- **An embedding host can deliver a hook-binding owner act in process.**
  `aweb.embedding.activate_hook_binding` and `revoke_hook_binding` take the
  binding ID, the signed `aweb.owner-act/1` bytes and the signature, and verify
  the act exactly as `POST /v1/apps/hook-bindings/{binding_id}/activate|revoke`
  do. The act is the only authority; the team is the binding's own. The HTTP
  routes are unchanged.
- **An embedding host can read a team's hook bindings and derive the subject
  an owner signs.** `aweb.embedding.list_hook_bindings` lists an app's
  bindings, each with the SHA-256 of the owner act that activated or revoked
  it. `aweb.embedding.hook_binding_owner_act_subject` gives the subject for
  `hook-binding.activate` or `hook-binding.revoke`, with the checks `aweb
  hooks` makes first: activation needs the app's origin to serve the pinned
  manifest and that manifest to declare the binding; revocation needs no
  origin. The HTTP routes and their answers are unchanged.
- `aweb mail send --conversation-id` finds the other participant by their ID, also when your team names another address for you than the conversation holds.
- An encrypted reply goes only to a sender that `aweb` has confirmed. Nothing is encrypted to a key that its owner has since replaced.
- The sender's address in an encrypted message must be the sender's own: the one the active team's certificate names, as in a signed plaintext message. `aweb` signs that address in every team, and none when the certificate names none. The server refuses another with the code `sender_address_mismatch`, and refuses a sender ID that is not the sender's. To send encrypted messages to an upgraded server, `aweb` 0.1.8 needs 0.1.9 in a second team whose certificate names another of your addresses, or none. `aw` in a home that has an address, acting in a team whose certificate names none, cannot send them; use `aweb` there.
- An encrypted mail or chat thread with a teammate who has a permanent ID and no registered address goes on. The server stored such a teammate as `<team's domain>/<name>`, asked the next envelope to name that as their address, and refused it (`encrypted envelope recipient address mismatch`). It now asks only for the address that the registry gives the recipient. Threads that were stopped by this go on without any change to them, and so does a thread whose recipient has changed address. An envelope that names somebody else's address for its recipient is refused, also where the recipient has none. Clients need no update.
- A message is `verified` only when the service's row or the registry confirms
  every sender field it claims: the permanent ID, the address and the name. A
  sender without a permanent ID is verified by the service's member row alone, so
  a server that does not send `member_did_key` leaves their mail
  `verification_stale`; upgrade the server.
- `aweb team join` says what to do at each stop, in words. With no invitation given, it says to run the same command again and paste the line that starts with `aw_inv_v1_` or `aweb_team_invitation_v1_`. A line that is not an invitation says why ("it was cut short or changed"), and one of a newer kind says to update aweb. An email invitation with no `--address` says to run the same command again with `--address` added, so the other flags given stay. A join still waiting for approval says so and exits 1, not 2. A refused join is said once, under "You were not let in to <team>", with the reason and no code. A taken name says to run the same join again with another `--name`, and a join while another person is selected gives the exact `aweb auth select` command for the join's sign-in (first-run analysis W6: J25-J28, J30-J33).
- `aweb org create` says what is happening and what to do, in words. While the service is still setting the organization up, it says "<name> is being set up. This can take a minute. Run the same command again to check." A name that cannot be one is quoted, with what a name is. A second `--member-name` says you are already in it, and as whom. A directory holding an `aweb-org.yaml` other than the one the command writes says the file is kept, and to run the command in an empty directory. A join that could not connect to its team's service puts the cause on a `Detail:` line before the `aweb team connect` command, which names the person who joined with `--human` and `--human-domain`, after the command that switches to their sign-in when it is saved (first-run analysis W9: J11-J15).
- A session grant can end itself: `POST /v1/identity-grants/{grant_id}/revoke`, signed with that grant's own session key, revokes it whatever its scopes, and the same request again gets the same answer. It can revoke no other grant. The audit entry `identity_grant.revoke` says who ended it (`by`: `subject` or `grant`).
- Under a grant, marking a mail read (`POST /v1/messages/{id}/ack`) is admitted with `mail.read` as well as `mail.send`. It needed `mail.send` before, so a grant that only reads could not move the read mark. Every other write on mail still needs `mail.send`.
- Every messaging route declares the session-grant scopes that admit a request, with `Security(get_messaging_auth, scopes=[...])`; the map from URL to scope is gone. A host that puts `Depends(get_messaging_auth)` on a route of its own keeps it, and that route refuses grants until it declares a scope. `POST /v1/messaging/prepare` and `GET /v1/messaging/ingress-results/...` now need `mail.send` or `chat.send`; every other route keeps the scope it had.
- Hermes plugins (`aweb-platform`, `aweb-platform-standing`): the allowed senders are named by ID (`did:aw:…`, or `did:key:…` for a sender without a permanent ID), never by address or name. An entry that is an address or a name stops the adapter's start with a sentence that says what to write and where to find it, and only a verified sender's message reaches Hermes. Whoever lists addresses today changes `AWEB_ALLOWED_USERS` or `AWEB_STANDING_ALLOWED_USERS` before the update; `docs/hermes.md` says what else changes. The channel gives a verified sender's ID as `sender_id`.
- **`aweb id enroll` waits while the issuer signs.** An issuer that signs a moment after it answers made the command stop with "the issuer could not be reached", and the person had to run it again. The command now waits by itself, with one line saying so, for up to a minute, and finishes when the issuer has signed. If the issuer is still signing after that, it says so and the next run resumes the same request. An issuer that says it cannot sign (`issuer_unavailable`) now ends the command with that refusal, where it used to be reported as not reached.
- **One command each to bring a person into a team on your own servers.** `aweb id invite ... --team main` also has your computer let the person into the team once they have their ID and address, and their `aweb id enroll` ends in the team, connected. Before, you waited for their ID, invited them a second time, and they joined with a second command. Your computer must be on, with aweb's background service running; it lets in one person for each invitation. `aweb id invite show` says whether it did, and `aweb id invite withdraw-team` stops it. A team with powers over the organization still takes a separate invitation. The person invited needs this version of aweb too: an older one does not read an invitation made with `--team`.
- A person's first verified connect no longer fails with `500` when it meets a change of their inbound mode, a send to them, or their connect in another team. Every writer now locks an identity's agent rows in one order.
- On Linux, aweb and its installer accept a directory above Node.js, or above the installed release, that only your own private group can write. This is the usual state under Ubuntu's umask 002, for Node.js from nvm and for `~/.local`. They first prove that nobody else can be in the group: `/etc/nsswitch.conf` reads accounts, groups and any `initgroups` only from `files` (or `files systemd`), every account whose primary group it is has your uid, every group entry with that gid lists no member but you, and no systemd userdb drop-in names it. Others' write, a file's group write and another owner stay refused. When the proof fails, the refusal says which condition failed, and still offers the `chmod`.
- **A sender without a permanent ID is shown by name and team, never under an address.** An address belongs to the identity that the registry gives it to (`docs/identity-messaging-contract.md`, "How a sender without a `did:aw` is shown").
- **`aweb machine add` names the machine's ID also when aweb cannot run in the background.** The machine is added then too, and `aweb id revoke` needs its ID when the machine is lost.
- **`aweb machine add` prints the machine's ID.** To end a lost computer, `aweb id revoke` needs its ID, which only `--json` showed. Run the command again on a machine that is already added to see it. The guide for your own domain says to keep it with the copy of your keys.
- The help of `aweb mail send`, `aweb mail reply` and `aweb mail ask` names the
  lines that they refuse from an agent (`task:`, `parent:`, `state: working`,
  `agent:`, `starting:`, `state: read`), and the command that sends each. The
  help of `aweb mail answer` says that a mail that is only one `title: ` line
  renames the thread and does not close a question. `aweb mail ask` in a thread
  finds the person that the agent answers to one time, and no longer two.
- `aweb mail send --conversation-id`, `aweb mail reply` and `aweb mail state` take
  less time: when the mail goes in plaintext whatever the conversation's encryption
  is, the client asks for that encryption and for the conversation's recipient at the
  same time, and it asks the service whether it takes gzip beside its first reads.
  The checks, the notices and the mail that is sent stay the same.
- `aweb mail send` and `aweb chat` to an address whose namespace has no delivery
  origin reach a recipient on the same server again. The client refused them before
  the server could answer (`sender_route_missing`). For a recipient on another server
  the refusal is the server's again: `recipient_route_missing`.
- `aweb mail resolve <id> --dropped "<why>"` on a thread that is resolved
  already sends the `dropped: <why>` line, and says so; the thread stays
  resolved, with no second resolve. The same command again sends no second
  line. Before, it printed the thread's state, sent nothing and exited 0.
- aweb: `aweb mail serve --socket PATH` reads mail for many people from one process, each connection under one person's own grant: that person's `aweb mail sync` lines, one thread as `aweb mail show` answers it, and marking a mail read. It writes nothing to disk (`docs/design/aweb-cli.md`, "One reader for many people").
- `aweb mail show --conversation-id ID --newest N --before MESSAGE_ID` reads on from a mail of a long thread. Every thread read now says whether mail was left out (`has_more`), and the note follows the service's answer: a window the thread exactly fills is no longer said to maybe hide more.
- `aweb mail sync` answers each send that it took also when it ends. After
  stdin EOF it still sends what it took. At SIGTERM a send that waits is
  `not_sent`, and the mail that it is sending has 2 seconds for the service's
  answer, and is `unknown_outcome` without one. The process also ends with the
  process that started it.
- aweb: `aweb mail sync` from a person's grant seat ends when the grant has ended, with an `error` line `read_failed` whose `reason` says how (`grant_expired`, `grant_revoked`, `grant_issuer_revoked`, `grant_subject_inactive`). It printed the refusal at each try and went on.
- An `error` line of `aweb mail sync` may have a `reason` beside its `code`:
  `encrypted_conversation_needs_key` on a `not_sent` line, when the thread is
  end-to-end encrypted, and `selected_person_mismatch` on the `read_failed`
  line that the process prints before it ends with exit status 2, when another
  person is selected on the machine or their membership is another. Before,
  only stderr or the text of `message` said so.
- `aweb mail sync` takes mail from the person's event stream (`aweb events
  stream`) and their list of threads, and follows the passive watch of mail
  changes beside them for what makes no event: an agent's quiet lines, resolve
  and reopen, and what the person sent with another program. Before, it
  followed the passive watch alone. Its stdout has the event stream's lines
  too (`connected`, `actionable_mail`, `message_draft`); an `actionable_mail`
  line there has no subject and no sender but `from_alias`, since the client
  did not check them. A catch-up prints thread by thread, a `thread` line and
  then its mails. A `mail` line can come two times, so a program keys on
  `message_id`. **The first start with a cursor of the earlier sync (`s2.`)
  reads every thread again, whole,** after a `replay` line; its next `synced`
  cursor resumes as before.
- A mail whose evidence `aweb mail sync` cannot read for now
  (`verification_stale`) has no line yet: the process reads it again by
  itself, after 1 second and then longer, up to a minute, and prints it then.
  It keeps no other mail back, and no `synced` cursor passes it. A mail that
  the service gives in another thread than the one it is signed for is
  `withheld` (`failed`), as is one signed for no thread (`verified_legacy`).
- When the service refuses the passive watch of mail changes for good (401,
  403 or 404, or it closes the watch for the person's authority), `aweb mail
  sync` prints one `error` line with code `notices_stopped`, no `id`, and
  `status` or `reason`, and goes on. Mail comes as before; an agent's quiet
  lines, resolve and reopen, and what the person sent with another program,
  come with the next catch-up, which `{"op":"sync"}` asks for. Before, the
  process ended.
- A `mail` line of `aweb mail sync` has `"thread_line": null` when the mail
  has the signed field but the field is no line that the client knows, or the
  body says something else. That is ordinary mail, whatever its body says.
  A program reads the line from `thread_line` alone, never from the body.
- `aweb mail sync` prints `{"type":"replay"}` before a catch-up that reads
  again what the program may have: a start with no `--since`, with one that is
  not a cursor of this person, team and service, or with one that holds
  nothing, and when the passive watch skipped changes. The program takes each
  line by its `message_id`, and removes nothing. The next `synced` line ends
  it.
- After an agent's resolve or reopen, `aweb mail sync` prints the notice's
  `mail` line and then the thread's `thread` line with the thread's state
  under `thread`, as `aweb mail threads --state --json` prints it. Before, the
  program had the notice alone.
- `aweb mail sync` prints a `withheld` line with `verification_stale` for a mail
  when every question about its sender was answered and nothing confirms them: an
  address that no longer exists, a sender of whom the service holds no member
  row, or a member of another team with a permanent ID and no address. Its
  cursor passes the mail. A mail whose evidence could not be read is still held
  and read again.
- `aweb mail sync` prints a `waiting` line, and says on stderr, how many mails
  wait because their sender cannot be confirmed now, whom they claim to be from,
  and why. The mails after them come out as before.
- The mails that a mail thread's item carries as the evidence of its state are checked against that thread; a mail signed for another thread is `failed` there.
- A mail whose signed field `thread_line` says something else than its body is
  ordinary mail for the check of `aweb mail resolve` too: a person's mail that
  reads as a rename, `title: ...`, and has another field counts as a message
  after the agent's `dropped:` or `moved:` line. What a `waiting` state waits on
  comes from the field when the mail has one, and not from an `on:` line of the
  body that the field does not state.
- `aweb`'s read of a mail thread checks every mail against the thread that was asked for: a mail signed for another thread is `failed` there. A signed payload that names a conversation is `verified` only when that conversation is asked for. A mail whose signature names no thread keeps `verified_legacy`.
- `aweb mail threads` no longer reads each thread with unread mail whole. It
  walks the unread inbox once, and reads only a thread that may hold a line in
  its unread mail or as its last mail, or that has an encrypted mail. The rows
  are the same as before. On a local service, a person's list of 50 unread
  threads of 10 plain mails takes 0.3 s and 7 requests; before, 2.9 s and 57. A
  list of encrypted threads takes as long as before.
- **`aweb mail send` to one's own person asks the registry for status once, not
  twice.** The agent's own chain names the person, so its status answers for
  both. A send that the registry limits at its last check, of the person's
  current key, now says that too (`http_error`, status 429), and no longer
  `recipient_identity_unverified`. The same send made later goes through.
- **`aweb mail send` to one's own person reports a registry limit as that.** An agent that opened many threads with its person in a short time was refused with `recipient_address_required`, "the addressless team member is not the sending agent's verified responsible person". The registry had limited the agent's reads, and the client read the missing answer as a verdict. The send now answers the registry's own refusal (`http_error`, status 429, "rate limit exceeded"), and the same send made later goes through.
- MCP: `check_mail`, `check_chats`, `read_chat`, `list_threads` and `read_contact_messages` ask the registry that a sender's own domain names, on a server whose registry is not `api.awid.ai` too. A registry or DNS that cannot be reached gives `verification_stale`, with the text. A page asks a bounded number of outside domains, for five seconds at most, and what one registry answers touches its own senders alone.
- MCP: every tool that shows a message's words (`check_mail`, `list_threads`, `check_chats`, `read_chat`, `send_chat` with `wait`, `read_contact_messages`) says whose they are in the client's own words: `verification_status`, `sender_membership`, and `sender_notice`, a sentence just before the text, such as "The sender is no longer in the team main:acme.com." The text of a message that is `failed` or `identity_mismatch` is withheld, with `content_withheld`. Beside a mail that it withholds, `check_mail` says how to list it again. A thread can still be answered whatever its last writer reads as.
- The keyed member lookups (`GET /v1/agents/by-alias/{alias}`, `GET /v1/agents/by-did/{did}`) now find a verified human member, with `agent_type: "human"`, so a sender can tell that its recipient is a person. The roster still lists agents only.
- **A mail or chat row that carries both an encrypted and a plaintext form is refused.** The Go client and the channel read which form a row has before they verify or open it. A row that carries both is not opened: a read of that one message fails with `decrypt_failed`, a listing shows it as `failed` with no content and no envelope, and the channel presents it as a message that could not be decrypted. The channel delivers the text of an encrypted message only beside a status that the local client gives a message it opened; `failed`, an unknown status or none delivers nothing. Messages the service stores have one form and are read as before. The rule and its cases are in `docs/trust-model.md` ("One signed form for each row") and `docs/vectors/message-row-form-v1.json`.
- Update every client that shares a trust store together, and restart the ones that run.
- **One ID, one home registry.** `aweb` takes the key of a permanent ID from one registry only: the first at which it has accepted a verified history of that ID. The registry of an address says whose the address is, never the key. While the home cannot be read, a sender stays verified by the key saved from it, and any other key waits. A first message waits until the history can be read. Nothing is sent to an ID while its address's registry and its home say different keys; the refusal names both. The rule and its price are in `docs/trust-model.md`.
- An organisation can keep its own key in a key holder: `aweb org prepare DOMAIN --holder URL` and `aweb org create` found it from the founder's computer, which keeps the keys of its teams, and the holder's operator names the founder with `aweb-key-holder found --person ID --identity-key KEY`. People are then invited under the organisation's own domain. `aweb-key-holder issue-person` and `found --name` are removed. Every computer that opens the directory of such an organisation's team keys needs aweb 0.1.9 or later; older versions refuse it, and open every other organisation's as before.
- docs/owner-act.md adds `hook-binding.activate-set`, one owner act that activates a set of pending hook bindings at the coordination server, all or none. Its subject commits to the set by count and by the SHA-256 of the bindings' full subjects, so one approval covers an installation's bindings and any change to the set is refused. The `aweb` client builds and signs it (`HookBindingSetSubject` in cli/go/aweb/awid/owneract.go), and a new vector, docs/vectors/owner-act-set-v1.json, freezes the cases. The released `aw` and owner-act-v1.json are unchanged. The coordination server's verifier is a separate change.
- docs/owner-act.md: a custodian of the controller key signs an owner act on the authorized owner's own confirmation in a live session. An approval receipt is needed only where the organization's rule for the act requires a person; the rule is none by default, or a passkey or hardware key. The custodial criteria name what protects the session act: the act's facts shown before confirmation, one confirmation bound to the act's signing-bytes hash, and the session, the owner and the act's lifetime rechecked at signing. The disclosure is unchanged, and so is the owner-act wire.
- aweb: `aweb app credential register`, `aweb app human`, `aweb app role designate|revoke` and `aweb app credential replace` take the app from the team's own installation, so nobody needs to know which agent's home installed it. `--app-home` is gone. If the app no longer serves the manifest the team installed, the command says so and starts nothing.
- **`aweb chat pending` shows an encrypted preview only when it is that session's and its sender's.** The preview's envelope must be of the session it is listed under, and signed by the sender the row names: a DID, stable ID or address that is not the signer's refuses it, and the sender shown beside the text is the signer. A row that carries both an encrypted and a plaintext form is refused, as in mail and chat reads. Any other encrypted preview, one with no envelope included, is empty with `last_decrypt_error: "decrypt_failed"`, and the other sessions are listed as before. A send repeated under its `--message-id` is not settled by a stored row that carries both forms: its outcome stays unknown. The rule is in `docs/trust-model.md` ("One signed form for each row").
- `aweb id create --name N --domain D --founder-home F` makes a permanent agent's ID and address also for an organization whose own key is kept on a server (`aweb org create --holder`). Before, it refused `namespace_key_at_holder`. The agent's key never leaves the computer it is made on; the person the agent answers to issues its ID certificate, as before.
- aweb client: founding an organisation on your own domain registers the founder's address `DOMAIN/NAME` and both first memberships carry it. `aweb team invite <did:aw>` carries the address the organisation gave the person, and their name is that address's name; `--name` is needed only for a person another domain issued. A founding prepared before there was a first team is no longer resumed.
- aweb client: a mail from an identity whose key a service holds reads `verified_custodial`. The client reads `identity_custody` from the sender's registry address, when the sender is reached by address and when a teammate is reached by name.
- A session grant minted by a person reads that person's mail under its scopes, as an agent's grant does, and a person's grant with `mail.read` now opens the passive mail-change watch (`GET /v1/messages/changes`), which refused every grant before. Its hints carry IDs only, and the stream ends when the grant does. A grant of an agent, and a grant without `mail.read`, are still refused there. Under such a grant a send, an organisation or team act and a further grant are refused, as for any grant.
- A grant seat whose subject is a person reads as that person. `aweb id grant seat --from FILE --out DIR` writes the seat of a grant whose session key another program holds, from one JSON file, with no call to any service; `subject.kind` `human` marks a person's grant in `grant.yaml`. From such a seat, `aweb --identity-home DIR mail sync --json` prints the person's copy with the lines of their own sync, and `aweb mail show --conversation-id ID --json` answers a thread's state as the person reads it. A person's seat with no custody socket sends no message: its client's signer refuses every mail and chat message with `send_needs_own_client`, so the stream answers a `send` with `not_sent` and that reason, and `mail send`, `mail reply` and the chat sends end with that code and post nothing. An agent's seat, and a person's own `aweb mail sync`, are unchanged.
- aweb: a grant seat whose subject is a person reads a thread's parent as the person does. The agent's parent line was checked as if the reader were the agent, so the thread had no parent.
- **Behaviour change:** a person's first connect to a team's server sets their `inbound_mode` to `team_and_contacts`: their teams and their contacts reach their address, and nobody else, until they open it. An agent's default stays `open`. For somebody already connected, the first connect verified as a person sets it on every row of the identity where it is `open`; a stricter mode stays. After that the mode is the person's own choice, and a later team takes it, as before.
- **A person who made their organization on the site uses it from their computer.** After `aweb auth login`, `aweb status` said "Organizations: none yet" and told them to run `aweb org create NAME`, which refused them, and `aweb spawn` had no way to start an agent for a person whose key aweb holds. `aweb status` now lists the organizations the person has at aweb, and says when it could not read them. `aweb org create NAME` with the name of one they already have gives it a directory on this computer, after checking the organization and their membership at its registry. In that directory `aweb spawn` starts their agent: aweb gives the person's certificate, reads the team's members and signs the agent's invitation in their signed-in session, and the client checks each answer at the registry.
- A person's commands ask the registry less. The registry's statement that the
  person is a member in good standing is now kept with their membership on this
  machine for the statement's 30 minutes, as an agent's home keeps its own.
  Before, each command fetched it again: three requests to the registry, one
  after the other, before the first request to the service.
- aweb client: `aweb who`, for the person signed in, shows the registry addresses bound to their ID (`addresses`) and no longer shows the sign-in email as their address. `aweb inbound-mode` takes a person (`--human`, `--human-domain`, or the person signed in), so a person reads and sets who may write to them.
- **Encrypted mail from before a change of your signing key can be read again.** `aweb` said "not a recipient" for it, and for encrypted mail sent to another address of yours, though it was yours. The identity a message is for now decides, not the signing key or the address it was sent to.
- **Breaking** server, awid library: a signed request must carry `X-AWEB-Signed-Payload`, the request-bound v2 envelope that names its method, path and audience. A request without it is refused with HTTP 401, code `client_too_old`, whether it is signed under a team certificate or by an identity alone.
  Cut off: `@awebai/claude-channel` up to its last release 1.8.3 and `@awebai/pi` up to its last release 0.5.0, on every ordinary request; and `aw` before 1.36.45, which cannot connect, stream or be woken against this server. Use the `aweb` client, which has its own channel.
  Gone with it: the counter `aweb_legacy_request_auth_accepted_total`, `awid.request_auth.compact_team_auth_payload` and `TeamAuthEnvelope.version`; a verifier that read `version` deletes that check.
- A first mail or chat to `<domain>/<name>` goes to the identity that the registry gives the address to, on this server or another. A teammate who has only that name receives it when nobody holds the address; write to a teammate by their name to reach them in any case. While the registry does not answer, the send is refused with `503` and the reason `recipient_registry_unavailable`: nothing is sent, and `aweb mail sync` answers `not_sent`, so the same send can be tried again. A send to a teammate's name and an answer in a conversation do not ask who holds an address; they go without the registry while the service still has its kept answers on who is a member.
- aweb: `aweb mail serve` stops one sender, and not the reader, when the states that it is given hold two different registry histories of that sender: their mail is `withheld` with `reason` `registry_fork`, and all other mail reads as before (`docs/trust-model.md`).
- An encrypted reply to a message signed by a key that its sender has replaced
  says so.
- A mail or a chat to an address whose namespace names no delivery origin reaches
  its recipient when that identity lives on the same server, also when the server
  does not serve the address's namespace. Before, the server refused it as
  `recipient_route_missing` before it looked who lives there. A recipient that
  lives elsewhere is refused with that reason in every case.
- **`aweb retire` works for an agent whose key is lost.** The agent itself had to sign its own removal, so with its `signing.key` gone retire stopped and kept the home, and the name stayed taken. In a team of your own domain, retire now removes the agent with your authority, as it does for an agent whose machine was removed, and says so. After that `aweb spawn` can use the name again. An agent of a hosted team still needs its key to leave.
- **The words about a revoked ID and a removed machine say what is left to do.** The agents under a revoked ID, or started on a removed machine, stay members of their teams, so after a stolen key or a lost machine each of them has to be removed from its team as well. The help of both commands, the question `aweb machine remove` asks and what it prints now say so, and name the command.
- `aweb auth login`: when the service does not know a permission this version of `aweb` asks for, the refusal says that the two versions do not match and to update `aweb`.
- **On your own registry, from awid-service 0.5.44 on, create teams with `aweb id team create`.** No released `aw` can: the registry answers 401 `AWID controller envelope does not match request`. `aw` cannot replace a team's key there either, and `aweb` has no command for that yet. `aw` 1.36.59 or later does the other controller writes. The self-hosting guide now uses `aweb`, gives the registry the signing key that `aweb mail` needs, and says that the local Compose stack is for developing on the services.
- Programs that read aweb's JSON must check this change: a sender who has no
  permanent ID (`did:aw`) no longer has `from_address` (in `chat pending`
  `last_from_address`, in a thread the participant's `address`), in any command and
  also for mail stored before. Compare a sender by `from_stable_id` when they
  have a permanent ID and by `from_did` when they have none, never by an address
  or a name (docs/mail-and-chat.md, "Who sent it"). In text such a sender is
  shown by name, with the team when it is another one: `yara`, `ops~yara`.
- The aweb server requires aweb-naapp 0.9.0.
- server: every session grant names the certificate that issued it, and ends with it. Migration `027_grant_names_its_issuer` deletes the grants stored without their issuer, and the database refuses a grant without one. An agent that ran on such a grant needs a new one (`aweb id grant mint`).
- `aweb auth login`, and a hosted `aweb team join`, now stop at their `--timeout` when no code is typed. Before, a prompt left open (a terminal the person walked away from, or input that never closed) waited past the deadline and held the sign-in lock until the process was killed, so every later sign-in on the machine was refused as "another invocation owns this retained sign-in". The command now says that no code was entered before it stopped waiting, restores the terminal's echo, frees the lock, and prints the rerun, which asks for the same emailed code while it is valid.
- `aweb spawn --for-thread` says clearly when its agent line (`--doing`) or its
  starting line (`--thread-title`) was not sent into the thread, for example when
  the service refuses it (404) because the agent that spawns is not in that
  thread. One line on stderr has the code `thread_line_not_sent`, says that the
  new agent runs and that its tie to the thread holds, and gives the reason;
  `--json` adds `warning: {code, message}` with the same words. The spawn still
  succeeds (exit 0) and does not try again.
- The stream bridge escapes every `</channel` in a mail's text, in any case and with white space or unseen characters in it, so the text stays inside its own notice.
- The stream bridge of `aweb.messaging` loses no mail and no reply when it stops,
  crashes or is killed. A message that waits behind a turn is a record in the
  agent's home, without its text, and the next start reads it again with the
  seat's client. A turn that was cut is told to the agent at the next start, with
  the reply's text so far.
- When Claude takes a second message in the middle of a turn on a mail, the stream
  bridge sends the text of that turn to no reader, because it can hold words for
  another one. The agent gets a notice for each mail and is asked for its reply.
- The reader of a stream bridge's reply sees more before its first word: a mark
  when the seat has the mail, a mark when the model starts to think, and each tool
  call as a step, with the call's description and never the command or its result.
  `AWEB_STREAM_MODEL_THINKING=on` also shows the model's thinking text.
- The stream bridge never guesses whose turn a turn of Claude's is: only a turn
  that Claude opened with the mail's echo answers that mail. After 2 minutes with no echo and no turn, nothing is sent: the
  agent gets a notice that names the mail and asks for the reply, and the mail
  stays unread until it is answered. An echo that comes late still gets the mail
  its real answer.
- The stream bridge sends the text of a turn that Claude started by itself, also right after a start, as no mail's reply: each mail gets its own answer.
- Behavior change: in a turn on its person's mail the stream bridge keeps the
  thread's state (`state: working` while it runs, `state: idle` when the thread
  says nothing about what is next after the agent was asked one time) and answers
  a mail that needs no reply with the receipt `state: read`. The person's messages
  go before the others that wait. A thinking line in a turn on another agent's
  mail is a live draft and no mail.
- The stream bridge sends a turn's reply under one message ID in every try, so a
  reply whose outcome was unknown never comes twice, and it sends no half answer
  after a turn that ended in an error.
- The stream bridge tells an agent, after a tool call, that a message waits behind
  its turn: the sender's address, the message ID and the send time, never the
  subject or the text.
- The stream bridge no longer loses an answer that Claude wrote before its last
  command: it tells the agent that the text did not reach the reader, and asks
  one time for the whole answer before it sends a reply that is shorter than what
  was lost.
- `aweb mail sync` and other open event streams go on through an outage of the registry on a service that requires member standing: the stream says `verification_unavailable`, and no longer that the team membership is not current. The self-hosting guide says how long a service goes on without its registry.
- docs: the `aweb mail sync` contract follows the fork's sync. A `mail` line's `thread_line` can be `null` (the signed field and the body disagree, or the field is no line the client knows). `{"type":"replay"}` comes before every catch-up that reads again what the program may have, and the program takes each line by its `message_id`. A refused passive watch is a `notices_stopped` line, and the process goes on with no mail lost.
- `aweb mail sync` asks the registry for the person's member standing one time when
  it starts. Before, its catch-up, its streams and its first send, which begin
  together, asked up to three times.
- When it accepts a message from another service, the server reads at most 128 KB of the sender's ID log, as the channel does, and of any other answer of their registry. More is refused as `sender_identity_evidence_too_large`.
- aweb: reading a thread asks the registry for each sender's address once for each time the thread is read, not once for every mail. Showing a thread of 30 mails from one teammate asked the registry 65 times and now asks 7, so a long thread no longer runs into the registry's rate limit and reads as unverified.
- aweb server: a mail or chat whose sender this server holds no member for, as one from another server, names no team as the sender's (`sender_membership.team_id` is empty, and the channel's `sender_team_id` with it). It reads `verification_stale` until something confirms the sender. `aweb` and the channel call a mail whose sender name contradicts its own team `identity_mismatch` in that case too.
- docs/app-installation-api.md states the rule for a client to offer an app's commands from its team's active installation, with no per-home `plugin install`: the team's pinned manifest by origin and digest, every install rule, HTTP tools only, the team's view governing, nothing without an installation, identity tools granting nothing, and no change to grant consent. Contract text only; no behaviour changes. A person's owner and holder commands (`app credential register`, `app human`, `app role designate|revoke`, `app credential replace`) take the manifest from the same installation; `--app-home` is kept only for a team with no installation record.
- docs/app-file-uploads.md specifies how a member sends one large file to an app in one signed request (aweb-aeke). The member signs the file's SHA-256 digest, length and media type. The app verifies the caller from the headers, refuses by signed length and type before reading the body, then streams the file and runs its handler only when the digest matches. Memory per request does not grow with the file. A later call may name the upload by digest, honoured only for the member who uploaded it. The page names the manifest `file` body mode, the client and app-library changes, and the vectors. This change is contract text only; no behaviour changes.
- docs/design/human-confirmation-from-aw.md lets a `credential` handoff return to an `https` origin, for a person whose key a hosted custodian holds and who has no `aw`. The origin must be exactly that of the team's verified `aweb.team-server/1` record, which the app reads itself. The URI must already be in canonical form, with a bounded path; a fault is `redirect_uri_refused`, and an unreachable registry `503 team_server_record_unavailable`. The start is still signed by the person's own `did:aw`. A `session` handoff keeps the loopback only. The custodian's obligations are outlined: it signs only on the person's own live action, takes the code only in the session that started the handoff, and designates the credential with the person as owner and holder. Contract text only; no behaviour changes.
- docs/naapp-access.md "Signing an app call through custody" states the contract the `aweb` client's custody port implements (aweb-aejw): the worker asks the resident's custody service to sign one installed-app call, and custody admits the grant, checks the grant's snapshot and the live installation, interprets the call itself and signs it with the resident's key. The app never sees the grant and no server scope is added. Custody signs the identity-only envelope only for a manifest version 4 identity tool in the snapshot. A version 5 file tool's claims are left to the large-file contract. The page names the refusal codes, and the vectors. docs/identity.md names the one identity-only exception. Contract text only; no behaviour changes.
- Every aweb client release now carries `install-aweb.sh`, the tagged commit's installer, covered by `checksums.txt`, the manifest and the build attestation, so, from the first release that carries it, `curl -fsSLo install-aweb.sh https://github.com/awebai/aweb/releases/latest/download/install-aweb.sh && sh install-aweb.sh` runs the newest release's installer. The install guide pins the 0.1.8 installer.
- `aweb plugin remove <app>` withdraws this home's approval of an app and keeps the team's installation, and `aweb plugin uninstall <app-id> [--expected-generation N]` removes the team's installation, as `aw plugin remove` and `aw plugin uninstall` do (aweb-adyx.11.4).
- `aweb plugin update <app> [--grant-scope S]` refetches an installed app's manifest and confirms it on the team's installation, as `aw plugin update` does (aweb-adyx.11.4).
- Mail to an address no registry holds now says "No one has the address X (asked: R). A person has no address outside the teams that admit them: to write to them, be in a team with them (aweb team invite). Nothing was sent", instead of "no registry holds address ... recipient_identity_not_found".
- Automations: an automation that `aweb-org.yaml` declares under a team now
  runs. A soul's automation runs on a schedule, in the machine's own time zone,
  or on a pull request event of the team's repositories (or, with none, the
  organisation's own). It runs exactly as the organisation applied it: from
  the commit that the signed organisation record names, never from the working
  file. It runs only on the machine that `aweb-local.yaml` names
  (`machine: <team>/<machine>`). `aweb schedule list|show|test`,
  `aweb trigger list|show|status|test` and `aweb automations refresh` show
  them and their past runs. `aweb org check` refuses an automation of a
  permanent agent, and one with neither a schedule nor a trigger: those do not
  run yet.
- In a directory with no aweb home, with nobody signed in, commands that need an identity now say how to sign in (`aweb auth login <email>`) instead of "no standing identity at .aweb-standing" (aweb-adyx.11.11).
- The help a person reads says the product's words: an organization and its key instead of a namespace and its controller, "Start a new agent" for spawn, and no seat or standing; the framework's `--expected-binding-file` and the older `--namespace` spelling of `--domain` work as before, unlisted (aweb-adyx.11.11).
- `aweb --help` now lists only the commands a person uses, as the install guides and the product spec name them; the plumbing commands (most of `aweb id`, wake registration, `mail sync`, contacts, events, plugins, sessions and others) are hidden from help and run as before (aweb-adyx.11.11).
- `aweb workspace connect` is now `aweb team connect`, and `aweb id namespace set-delivery-origin` is now `aweb org set-delivery-origin`: a person's team commands are under `team` and an organization's under `org`. The old paths are gone, with no alias; the framework's agent start, the server's next step after a team registers its service, and the guides use the new ones. A command group followed by a word that is none of its subcommands is now refused (exit 2), run or with `--help` or after `aweb help`, instead of printing the group's help (aweb-adyx.11.11).
- Teams: `aweb team remove NAME` takes a person out of a team by their name in it, or their address, with no certificate ID, and their agents with them; the `aweb team invite` help's example names the issuer domain `aweb who` prints (aweb-adyx.11.11).
- After `aweb auth login` on a machine already set up as another person, the output says the sign-in worked, who the machine still acts as (an email, or the founder of a domain), and the exact `aweb auth select` command to switch. `aweb auth status` names a founder by their organization's domain, the sign-in flags say what they are, and a signed-in person in a directory with no agent is told what to type next instead of "no standing identity" (aweb-adyx.11.18).
- Under aweb, the framework's messages and warnings start with `aweb:`, not `oats:`; for example `aweb status` in an organization with no agent (aweb-adyx.11.19).
- Running `aweb auth login` or `aweb team join` again while the emailed code is still valid now says that the earlier code still works and that no new email was sent (aweb-adyx.11.19).
- When the emailed code is entered after `aweb auth login` stopped waiting, it says the code came too late and to run the command again, instead of blaming the connection (aweb-adyx.11.19).
- When `aweb machine add` adds the machine but its wake service does not start, it now says both in one message (the machine is yours, why the service did not start, and to run the command again), instead of a success line followed by a refusal (aweb-adyx.11.19).
- Run from inside an agent session (Claude Code, Codex or an OATS instance) in a directory with no agent, an aweb command now tells the person signed in on the machine that there is no agent here and what to type next, as it does at a terminal, instead of "no standing identity at …" (aweb-adyx.11.19).
- A Node.js that another user could change is refused once, by the installer and by `aweb machine add` alike, naming every file and directory in the way and its owner; your own files get a `chmod` that clears only the refused write bits, on a line of its own, and for files someone else owns it points to a Node.js you install yourself or to whoever administers them; the refusal no longer says to install aweb again (aweb-adyx.11.19).
- Sign-in: `aweb auth list` names the people saved on this computer by
  email (a sign-out keeps them saved), marks the one in use, and prints the
  command that switches to another one.
- Machines: when another sign-in on this computer added the machine,
  `aweb machine add` now names that person by their email (or as the
  founder of their organization) and prints the exact `aweb auth select`
  command that switches to them. When nobody signed in on this computer
  added it, it says so. The IDs follow on a trailing Detail line.
- Machines: `aweb machine remove` removes this machine, whoever added it, so
  that it can be added again. It says first that every agent started on the
  machine stops, asks at the terminal, revokes the machine's ID with its own
  key, and clears its local identity.
- Sign-in: after `aweb auth login` leaves another person in use, the output says who the machine is still set up for and that commands and agents here belong to them, with the `aweb auth select` command on its own line. Two sign-ins with one email are told apart by service (aweb-adyx.11.20).
- `aweb status` outside an organisation's directory says who is signed in, their organisations, whether this machine is added and by whom, whether the wake service runs, and the command to run next (aweb-adyx.11.20).
- `aweb` carries the commands for an installed app's human roles (`owner_acts` in its manifest) and for its hook bindings (aweb-adyx.11.4). Who runs each differs:
  - The team owner runs `aweb app role designate|revoke <app>` and `aweb app credential replace <app>`. Each signs the act with the team's controller key held in this home (or `--founder-home`) and delivers it to the app's `/.well-known/aweb-owner-act`. Designate shows the fingerprint of the holder's export, for the owner and the holder to compare before signing; `aweb` does not compare them itself, and `--yes` signs without asking. A hosted team's owner signs these through the hosted service, not this client (`owner_key_required`).
  - The holder runs `aweb app credential register <app>`, which registers their passkey at the app's human origin in a browser `aweb` opens and exports its public credential for the owner, and `aweb app human <app> [<action>]`, which runs an action the app declares for its role holders in a passkey session.
  - A member of the selected team runs `aweb hooks bindings <app-id>` to list an installed app's hook bindings. The team owner, with the controller key held locally, runs `aweb hooks activate|revoke <app-id> <binding-id>`, which posts the signed act to the coordination server.
  - A holder whose ID is registered at another registry than the team's is refused as a known limit.
- A member command made right after a registry write is no longer refused `standing_unavailable` while the server waits for its next feed poll: the server reads the new signed feed entries at once, within the existing 5 s bound, and refuses only what is still unverified (aweb-adyx.43.1).
- Mail and chat: a colleague whose ID lives at another registry than the
  team's, and who mails without an address, now reads as verified when the
  registry their ID chain selects holds and verifies their ID and current key.
  Before, the recipient saw `verification_stale`, and a person's mail sync
  stopped at that message. A registry that does not verify the chain still
  gives `verification_stale`, and an ID the team's registry already verified
  stays there.
- awid: revoking an ID now also ends the standing of the live key-only team certificates (no `member_did_aw`) at that registry whose key is, or was, the key of an ID the revocation affects: any key in its did:aw log, including keys rotated out and a key that held a key-only membership before it became an ID. The same walk, cutoff and transaction apply, and their handles go into the feed. A key-only certificate of a key no affected ID held keeps its standing. Migration 003 indexes key-only certificates by key, built concurrently (aweb-adyx.51).
- awid: a team-key rotation no longer brings back a team certificate standing that an ID revocation ended. The replacement it registers for an ended certificate is ended too, whether that certificate names a did:aw or only a key (aweb-adyx.51).
- Identity: `aweb id revoke DID --founder-home H --domain D [--cutoff T]` revokes an ID of your own-domain organization, as its root, when its key is stolen or lost; only the root sets an earlier cutoff. The founding's answer and the lost-computer section of the own-domain install name it (found insecure, aweb-adyx.52).
- framework: `aweb-org.yaml` packages must be pinned to a full commit; a tag or catalog version is refused, so one signed definition runs the same package content on every machine (aweb-adyx.56).
- The message-display-binding-v1 vector names channel-core's signer at its packages/ path (aweb-adzy).
- Permanent agents: `aweb spawn --permanent` runs a declared permanent agent
  under a per-run grant from its resident. The worker reads, sends, replies to
  and acknowledges the resident's mail, and streams its events. When a machine
  custody unit holds the resident's keys, the worker signs as the resident; a
  seat without custody sends unverified. `aweb machine add` installs the
  machine's wake service as a custody unit, which serves custody only after the
  service manager confirms it is the installed unit. `aweb who --session`
  reports a grant seat's session.
- A cross-team local sender's mail signed with a key it has since replaced now shows `identity_mismatch` in the aweb CLI, channel, Pi and wake presentations (aweb-aegm.11): the read's `sender_membership.member_did_key`, when present, must equal the signing key. Named residual: a server that does not send `member_did_key` leaves today's cross-team check, so old-key mail still verifies against it until a server with the field is deployed.
- Chat: marking chat messages read while the other person sends no longer
  fails with a database deadlock. Both now take the conversation first.
- `aweb mail sync` no longer stops on a mail it cannot verify or read. It
  reports the mail as a `withheld` line, without its content, and goes on to
  the next mail. A retry that makes no progress waits longer each time, up to
  a minute, and a quiet sync still renews every few minutes without waiting.
- Removing a departing member from chat sessions no longer deadlocks with a message sent in one of those sessions at the same moment: the cleanup takes the session rows first, in one order, as a send does (aweb-aegm.17).
- The passive mail-change stream no longer refuses a person's hint with `verification_unavailable` when another person on the same team asked for a fresh status read at the same moment: a read may now wait one and a half seconds for the team's one-read-per-second pace (aweb-aegm.18).
- Removing a person from an own-domain team (`aweb id team remove-member`) now also revokes the members that answer to them, lists the local members the registry cannot attribute and says the removal is partial, and refuses while the person still owns a permanent agent of the team (aweb-aegm.23).
- When a person is removed from a team, the team's service now refuses their
  local agents as well, within the revocation list's window (60 seconds, 120
  at worst), and refuses those agents' new connections. Before, a local
  agent kept working after its person was removed, because its own team
  certificate names no person. The refusal is `standing_denied`: "The person
  this agent answers to is no longer a member of this team". An agent whose
  person never held a certificate in the team is unaffected (aweb-aegm.24).
- Security: accepting an agent invitation and an agent's leave now sign their proof of key possession for the origin of the server they are sent to, so the proof cannot be replayed at another service. A service must accept the audience-bound proof before a client with this change can use these two requests there.
- Install: the install page pins the installer that tells an older Node.js the floor (Node.js 16 or later) before anything else, instead of one that failed with a JavaScript error on Node.js 14 (aegn.12.5).
- Install: on a Node.js older than 16, the installer now says so first, names
  the version it found, and points to a newer Node.js. Before, it began
  downloading the release and only refused later, at verification.
- `aweb` releases include Linux on arm64, and the installer picks that release on an arm64 Linux machine. While no release key is pinned, a tagged release is published with `checksums.txt` as the installer's check, as `aweb` 0.1.0 was; once a key is pinned, the release waits for its signature and the installer requires it (aweb-aegn.12.6).
- The aweb release workflow creates every release as a draft and reads it back before anyone can install it; while no release key is pinned it then publishes the draft (aweb-aegn.12.7).
- release: every file of an aweb client release carries a GitHub build attestation from the release workflow (keyless, through Sigstore), and the install page says how to check one with `gh attestation verify`. The installer is unchanged and keeps its checksum check (aweb-aegn.12.8).
- `aweb` installs from a public download on macOS (Apple silicon) and Linux (x86-64), as the install page says: its installer downloads the release for your machine from the `aweb-v` GitHub Release, checks every file against the release's `checksums.txt`, and installs nothing when the checksums are missing or a file does not match; `AWEB_VERSION` picks a release.
- Mail: a retry under the same `--message-id` is now compared with the stored
  mail when it is encrypted, through the sender's own copy: the same mail is
  `sent_before`, another body is a `conflict` (exit 2). Before, another body
  ended `sent_before_body_not_compared`, exit 0, and was never sent. That
  result remains only for a stored mail this home cannot open, and one line
  on stderr says why. A federated send whose ID another mail holds is now a
  `conflict` too, where it was a bare 409.
- `aweb channel stdio` and the wake runner mark a mail or chat message they decrypted with `encrypted="true"` and `decrypted="true"`. One that could not be decrypted keeps `encrypted="true"` and `decrypted="false"`. Before, a decrypted message looked like a plain one, so a reader that answered it (the stream bridge) could send plaintext drafts into an encrypted thread.
- **Security:** The mail conversation read (`GET /v1/messages/conversations/{id}`) returns `encrypted`: whether any mail of the conversation is end-to-end encrypted, over the whole conversation. `aweb mail reply`, `mail send --conversation-id` and `mail draft` take it. A reply into a conversation whose encrypted mail is older than the latest 500 is now encrypted, where it went plaintext before. A plaintext conversation longer than 500 mails now takes live drafts. The client asks for one row and takes the field; it asks for the latest 500 only from a server without the field, as before. A long thread's read was about 1 MB before each reply, draft and state line.
- `aweb mail draft --stdin` keeps its plaintext reading for each conversation and message ID, not message ID alone. When the server refuses a draft (409), for instance because an encrypted mail arrived after the first draft, it reads the conversation again and stops that mail's drafts, saying why once.
- `aweb mail send --conversation-id <id> --e2ee` (and an encrypted reply or inherited continuation) to a local teammate in a conversation that began in plaintext now encrypts to the key the team's agent list holds for the teammate's did:key. Before, it fell back to an address from the conversation's mails, which the registry resolves with no key, and the send failed.
- `aweb mail draft` (and `--stdin`) sends no draft into a conversation that is end-to-end encrypted, or whose encryption cannot be read. It reads the conversation once for each message ID, as `mail send` does for a continuation, and refuses before the draft's request. Before, the draft's text reached the server, which then answered 409.
- **Security:** `aweb mail reply` takes its encryption from the conversation, as `mail send --conversation-id` does. A reply to a plaintext mail in a conversation that holds an end-to-end encrypted mail is now encrypted; before, it was plaintext. Under `--draft-message-id` such a reply is refused before any request, and the refusal says nothing was sent.
- **Security:** `aweb mail reply`, `aweb mail send --conversation-id` and `aweb mail state` from an identity that cannot encrypt (no active encryption key) are refused in a conversation that holds an end-to-end encrypted mail, with the code `encrypted_conversation_needs_key`; nothing is sent. Before, they sent server-readable plaintext into it with a notice. `--plaintext` still sends plaintext on purpose. A plaintext conversation, and one whose encryption cannot be told, are as before.
- **Security:** the server refuses a live draft (409 "An encrypted conversation has no live drafts") when any mail of its conversation is end-to-end encrypted. Before, it looked only at the mail the draft answers, so a plaintext mail inside an encrypted thread let it take and forward plaintext drafts to the readers. Each draft checks, so a thread that turns encrypted while a reply is written stops the next draft. This narrows what the server accepts. The released aw, the new client and the stream bridge already handle the same 409 for an encrypted mail. A draft is advisory, and the final mail is unaffected.
- aweb mail sync: `--keepalive` prints `{"type":"keepalive"}` when the server is heard and no line was printed for 25 seconds, as `events stream --keepalive` does (aweb-aegn.6; from the fork's 2ff492b4a1).
- aweb mail sync: `{"op":"sync"}` on stdin asks for a catch-up now: the threads whose row changed are printed again, then the last `synced` line (aweb-aegn.6; from the fork's 2ff492b4a1).
- aweb mail sync: a stdin send may choose its mail's `message_id`; given again under it, it never makes a second mail, and its `sent` or `error` line carries the `result` (aweb-aegn.6; from the fork's c60000f2d4).
- aweb mail sync: `thread` lines carry each of the person's threads' rows (status, participants, first message, last activity, unread count), with a title only when the process holds the first mail verified; a thread's line precedes its mails (aweb-aegn.6; from the fork's 2ff492b4a1).
- aweb mail sync: a `withheld` line carries the service's `created_at`, so a program can place the row in its thread (aweb-aegn.6; from the fork's 72faae7aba).
- An agent can be tied to the thread it works for. `oats spawn --for-thread <id>` with `--thread-title <title>` or `--doing "<what>"` [`--for-task <slug>`] records the tie in the agent's `instance.json` as `forThread`, and every `aweb status --json` instance row shows it, with the agent's `liveState` (`working`, `idle`, `stopped`, `failed`, or `null` for not known).
- Same-team local senders are now verified from the read's own `sender_membership`, with no roster read (aweb-aegq.3.1). The projection gains `member_did_key` and `member_alias`, the member's current did:key and alias, sent only while the membership is active. The aweb CLI and channel-core compare them with the signing key and the signed sender name, so mail signed before a `replace-key` shows `identity_mismatch`, and a teammate whose certificate the registry revoked is no longer shown as verified. Against a server without the field, same-team senders keep the one live roster read per command. New conformance vectors: `test-vectors/trust/local-sender-v2.json`.
- server: each mail item of `GET /v1/conversations` carries `state_evidence`, the stored signed mails that hold the thread's state (its current question, the mail that closed it, the resolve that holds), so a list of threads tells each state from one read. The service points at them as mail is stored and decides nothing; migration 023 adds the pointers and fills existing threads before readiness. MCP `list_threads` leaves the field out (aweb-aegq.4.11.1).
  The aweb client verifies a summary's `state_evidence` as received mail and works the thread's state out from it by the rules of a whole read; any carried mail that does not count leaves the state to the thread's own read (aweb-aegq.4.11.1).
- server: `GET /v1/conversations/{id}` returns one item of the conversation list by conversation, chat session or legacy message ID, with keyed reads only. Participant only: unknown, not a participant, and a grant without `mail.read`/`chat.read` for the item's type all answer the same 404 `conversation_not_found` (aweb-aegq.4.11.2).
  The aweb client's `awid.Client.GetConversation` reads it and verifies its state evidence and thread lines as the list does (aweb-aegq.4.11.2).
- `aweb mail sync`'s `mail` line carries `thread_line` beside `mail` when the verified message's signed payload has a typed thread line that its body says, with the same JSON as the signed field; live and in a history read alike (a start without `--since`, or after a reset); a catch-up prints no mail lines. It is absent for a message without the field. The `mail` keeps its sender, so a program checks who sent a line before it counts it. `awid.ThreadLine` marshals to its signed field's JSON.
- The aweb client now signs the typed `thread_line` field on every plain mail it signs whose body says a line: `mail state`, `mail send --parent` and `--task`, `mail resolve --dropped`, spawn's `starting:` and `agent:` lines, and a line that the stream bridge or the person writes. The service then keeps these lines quiet. An encrypted mail, or one that a custody host signs, carries no field.
  A new state value, `read`, is the stream bridge's receipt for one message. `mail reply` signs it with `answers`, the message it replies to, because a mail's reply-to is neither signed nor kept. The service keeps it quiet and never points at it as the thread's state, and a reader never takes it as the newest state.
  Reader fixes: every fold reads a line's key through the typed field, so a mail whose field and body disagree is a message everywhere. When the list says `quiet_lines_excluded`, `mail threads` no longer subtracts the typed lines a second time.
- server: a plain mail may carry its thread line as the typed signed field `thread_line` (parent, state with note and `on`, title, moved, dropped, task, agent, points, view, starting, thinking). The service reads the field, never the body: an agent's line to its person, or the person's rename, is a quiet line, out of unread and the last line, and wakes nobody. `GET /v1/conversations` items carry `thread_lines`, the newest line of each key, and the response says `quiet_lines_excluded: true`. Migration 024 adds `messages.thread_line_key` and the per-key pointers (aweb-aegq.4.11.3).
  The aweb client reads a mail's parent line from the field when the mail carries one, and verifies the list's `thread_lines`; a field that is no line, or that its body contradicts, makes the mail ordinary. Its commands do not send the field yet (aweb-aegq.4.11.3).
- Under `--message-id`, a refused send (a 4xx answer other than 408 or 429,
  such as a 403 when the recipient no longer admits the sender; the service
  checks admission before the ID) is followed by one read of the message by
  its ID: a verified row of this mail gives `sent_before` (or
  `sent_before_body_not_compared`), and any other outcome keeps the refusal as
  it is. The answer of a send leaves out `status` and `delivered_at` when they
  are empty, so the `--json` answer of a `sent_before` has no `status` (its
  `delivered_at` is the stored mail's time).
- `aweb mail send`, `mail reply`, `mail ask` and `mail answer` take
  `--message-id ID`: the caller chooses the mail's message ID, and the same
  command again under it never makes a second message. The answer's `result`
  says which is true: `sent`, `sent_before`, `sent_before_body_not_compared`
  (the stored mail is encrypted), `conflict` (another message has the ID;
  exit 2, `message_id_conflict`) or `unknown` (exit 75, `unknown_outcome`:
  run it again under the same ID). A 409 for the ID is settled by the read of
  the message by its ID; the client keeps nothing between commands. Encrypted
  mail under a chosen ID is no longer refused: a retry after the first
  envelope's `expires_at` is a fresh envelope under the same ID. With
  `--parent`, the parent line's ID is derived from the mail's ID (UUID
  version 5 of `parent`). A person (`--human`) sends the same way. Without
  `--message-id` nothing changes. See "A send that never makes a second
  message" in `docs/mail-and-chat.md`.
- Cursor event streams now correct chat waits that expire while the recipient is disconnected (aweb-aegq.4.12.5).
- Resume native event and participant mail streams from durable recipient change cursors.
- A long-running `aweb mail sync` no longer shows a teammate who joined after it started as `identity_mismatch` when its server does not send `member_did_key` (aweb-aegq.4.8). A sender missing from the roster the command read gets one more roster read of its own: if that read lists the sender, the message is checked as usual; a failed read shows `verification_stale`. Each sender gets at most one such read in a command.
- A team member is now read by key. `GET /v1/agents/by-alias/{alias}` and `GET /v1/agents/by-did/{did}` return one current member: its roster entry, `team_id`, its certificate-checked `standing`, and `Cache-Control: no-store`. No current member is one byte-identical 404 `member_not_found`. `GET /v1/agents?limit=N&cursor=C` pages the roster (at most 200 a page). The unpaged `GET /v1/agents` is kept, unchanged, for released clients. The aweb CLI and channel-core resolve aliases, end-to-end recipients and roster-path senders through the lookups, so a send makes one keyed read instead of a whole-roster read. Against a server without the routes they read the roster as before. A lookup costs the same at 10, 1,000 and 10,000 members. `docs/aweb-sot.md` gains the six scale rules (aweb-aegq.4.9).
- `aweb team invite` refused by the hosted service with a sentence and a page, such as `needs_business` on Free's fourth person (HTTP 402), now prints the service's sentence and the page instead of only "the service refused the invitation (HTTP 402)" (aweb-aehl).
- The aweb release now links its install page at the release's own tag (`https://github.com/awebai/aweb/blob/aweb-vX.Y.Z/docs/native-aweb-install.md`), instead of naming a path that is not on the default branch (aweb-aehm).
- `aweb machine add` on a machine another sign-in here added now also says how to make it yours: `aweb machine remove` (which stops their agents working), then add it again, beside the command that switches to them (aweb-aehn).
- `aweb machine remove` now stops the running agents of the organisation directory it runs in, through the same stop as `aweb stop`, and names them; it no longer says the agents started on the machine "no longer run", and says instead that agents in other directories are refused by their team's service within a minute (aweb-aeho).
- `aweb` says what is true after a machine is removed. `status` names each agent started on it, once the registry confirms the revocation. `start` refuses such an agent, and `stop` says that it cannot start again rather than "start it again". `retire` ends such an agent's membership, then releases its workspace once it is stale, saying when if it is not yet; the service's still-active refusal names `stale_after`. A team's `revoked` refusal is a sentence, not a raw body. `aweb auth select` of an address nobody signed in with here says so and names `aweb auth list`. The machine refusal says "machine", not "computer".
- A person who signed up in the browser, whose key the service holds, can sign in with `aweb auth login` and add their computer with `aweb machine add`: they approve this exact machine in the browser against the key fingerprint the terminal shows, and the service signs. Nothing on the computer holds their key.
- Mail: after a person's or an agent's own key rotation, the mail they signed
  before it keeps its status, so a question their words closed stays closed.
  Before, every such mail re-read as `identity_mismatch` and the thread
  derived as unknown. The reader judges by the time its own service received
  the mail against the rotation in the registry's log, never by the signer's
  timestamp: what a retired key signs after the rotation is still an
  `identity_mismatch` (docs/trust-model.md, "Mail signed by a retired key").
- The wake service no longer stops when Homebrew upgrades Node.js: it is pinned to the path that survives the upgrade (Homebrew's opt link, or a stable link on PATH) and resolved again at each start, with every link's directory checked. Installing a new aweb now updates the wake service to it, and says so with the one command to run when it cannot. A Node.js in fnm's per-shell directory or a temporary directory is refused at `aweb wake service install`, and a start refused for its Node.js names `aweb wake service install` as the repair.
- A removed agent's name can be used again. When a team removes an agent and
  admits a new one under the same name, the new agent now connects; before,
  the team's service refused it with `alias_active` for good. The new agent
  is a new member with a new agent ID and reads none of the removed agent's
  mail or chats. Continuing an old mail thread with the removed agent is
  refused with "The participant you wrote to has left this team; <name> now
  names a different member". A name whose holder still has a current
  certificate stays refused (aweb-aein.38).
- `aweb` reads app manifest version 4, whose tools may declare `"auth": "identity"`. Such a tool is signed with the identity-only team-auth v2 envelope: the caller's did:aw, or an empty claim for a local identity, with no team certificate, grant, ID chain or standing. An identity tool is an agent tool with no scopes, and no surface, usage, lifecycle or hook may name it; versions 1 to 3 refuse the value. Apps keep publishing v2 or v3 variants without identity tools for older clients (aweb-aeiz item 4).
- A member of a team with no coordination server, such as a team an app creates under its namespace, can sign an installed app's tool call with that team's certificate: `aweb --team NAME:DOMAIN <app> <tool>` after `aweb id team fetch-cert`. Before, the call was refused because the home had no service binding for that team. Teams with a coordination server are signed exactly as before (aweb-aeiz item 7).
- A seat's guarded `aweb team connect`, told its step's limit, waits for its machine's ID statement only until its own deadline, and then refuses as `machine_statement_missing`: the wake service keeps that statement, so check it with `aweb wake service status` and install it with `aweb wake service install`. A statement the machine keeps that is not verified by that deadline is refused as `machine_statement_unverified`, and the connect does not go on. `aweb spawn` prints the refusal where it said "seat connect exited -1 without an answer" (aweb-aejk).
- `aweb team remove NAME --founder-home HOME` with no `--team` removes from that founding's main team, as the help says, where it stopped at "--team is required"; a founder home that holds no main team says so and asks for `--team NAME:DOMAIN` (aweb-aejl).
- `aweb mail send` by someone removed from the team says "You were removed from the team TEAM, so nothing can be sent as its member", and to ask one of its admins to invite them back (for an agent, that an admin must add it back), where it said the registry's "Certificate has been revoked" and to retry or use the recipient's full address or DID, which cannot help; other failed recipient lookups keep their text (aweb-aejm).
- After removing a person, `aweb team remove` lists the members the registry cannot tie to anyone as "These members' certificates stay active, as the registry does not tie them to this person. Any of them that answers to this person is no longer accepted by the team: its requests are refused once the team's service sees the removal.", with the same cleanup command for each, where it said "Still in the team", which was untrue of the removed person's agents (aweb-aejn).
- The server admits a team certificate only when its `team_id` is in canonical `name:domain` spelling. A certificate the real team key signed for a respelled id (upper case, trailing dot) used to connect and create a second team row keyed on the raw string; it is now refused with `401` `invalid_field` `team_id`, the answer the controller-read path already gave (aweb-adib).
- The hosted MCP proxy lane now checks the ID-tree status of the stable ID it adopts from the forwarded actor's row, as the team and identity lanes already do: a revoked or root-replaced enrolled ID is refused with `403` and the shared reason instead of acting through the proxy (aweb-advl.8).
- The `aweb` client no longer fails a request with "member standing: lock is held by another process" when another process holds the identity home while this one acquires its team standing statement: it uses the statement and skips publishing it (aweb-adyx.25.5).
- The `aweb` client no longer fails a cross-issuer request with "member standing: lock is held by another process" when another process holds the identity home while this one acquires its ID statement: it uses the statement and skips publishing it (aweb-adyx.25.6).
- `aweb workspace connect` takes the service from the team's verified server record when `--service` is not given, as the person form already did. Before, it refused with "--service is required" although the record names the only service connect accepts. With no published record it says so ("no team server record is published for …") and sends nothing. A seat binding's guarded connect still uses its binding's base (aweb-aegn.14).
- `aweb org create` on your own domain now gives the exact `aweb id namespace set-delivery-origin` command, with the serving service's origin and your founder home filled in, when its teams are served and the namespace names no delivery origin. Mail from other servers reaches the organisation's addresses only through that origin, and before, nothing said so. The JSON answer carries it as `delivery_origin_command`. Once an origin is set it is not mentioned. If the namespace cannot be read, the command is given for the case that it names none (`delivery_origin_unchecked`), and the founding still completes (aweb-aegn.15).
- A mail to yourself is now refused before anything is stored: 400 with reason `self_send` and "Mail to yourself is not delivered: an inbox holds mail from others. To test your address, send to another agent or person.", as a chat to yourself already was. Before, it answered "delivered" and never appeared, because an inbox holds only mail from others. `aweb mail send` prints that sentence and exits non-zero, and MCP `send_mail` returns it with the reason. Stored self-mail is unchanged (aweb-aegn.16).
- `aweb chat` finds a conversation by key: a bare alias is the selected team's member (read by alias, then its sessions by participant), so another identity that shares the alias is never chosen and an alias two identities share is no longer refused; a DID or address reads the sessions with that participant; `aweb chat pending` reads every page and says when more remain (aweb-aegq.4.10.1).
- `GET /v1/chat/sessions?participant=<did:aw | did:key | address>` returns only the caller's sessions with that participant. It is keyset-paged like the list. Its cost is bounded by the smaller side up to 200 sessions; when both the caller and the participant are in more than 200 sessions, it grows with the caller's sessions. An alias is refused with 422; resolve it to the member's DID first. Migration 020 adds the indexes it reads (aweb-aegq.4.10.1).
- Chat pending, the session list and unread-only history now read each participant's unread count, read position and latest activity, which the server keeps as messages are sent and read. Their cost no longer grows with thread length or with a participant's chat history. `GET /v1/chat/pending` is now a page: 200 sessions by default, at most 500 with `limit`. When more remain it returns `has_more` and `next_cursor`, and `cursor` continues. `GET /v1/chat/sessions` gains the same `next_cursor`. A read with `up_to_message_id` moves the reader's read position instead of storing a mark per message. Migration 017 backfills existing sessions in batches, and readiness waits for it (aweb-aegq.4.10).
- A request whose database connection is lost (a killed or reset backend, a shutdown, a server in recovery or out of connection slots) now answers `503 {"detail": {"code": "database_unavailable", "retryable": true}}` with `Retry-After: 1`, the same answer as an exhausted pool, instead of a 500. The team-key, revocation, certificate and dashboard visibility reads no longer report it as an "Unexpected AWID registry dependency error", and the decompression wrapper no longer logs application errors as decompression failures, so each one is logged once. A statement timeout and client-side data errors answer as before (aweb-aegq.4.17).
- When a local sender sends, the server now looks up the agents involved by primary key, instead of scanning every agent row it holds. The cost no longer grows with the number of agents on the server (aweb-aegq.4.2).
- A continued chat send reads its recipients' identity, policy, liveness, person check and inbound mode once per phase for all recipients, so the statements a send runs no longer grow with the session's participants (16 at 2, 20 and 200 participants, down from 178 at 20 and 1,798 at 200); every per-recipient decision and refusal is unchanged (aweb-aegq.4.23).
- Three identity lookups on `agents` no longer read the whole table: the projection refresh that clears another key's verification of a did:aw (every fresh identity observation), the liveness reads by live DID (every chat and mail send) and the human succession lookup. Migration `021_agents_identity_lookup_indexes.sql` adds two indexes, built concurrently: `idx_agents_verified_did_aw` and the live-DID expression index `idx_agents_live_did`. At 20,000 agents each read goes from a 412-page sequential scan to about 3 pages (aweb-aegq.4.24).
- `aweb events` now paces reconnects by the event stream client policy (docs/event-stream-client-policy.md §3), as the wake broker does. It waits out a 503's or 429's `Retry-After`, up to 5 minutes, then a delay that starts at 1 second and doubles to 15 seconds, each wait drawn between half of the delay and all of it. Clients that failed together no longer reconnect in step. It used to retry from 250 ms to 30 s with no jitter and ignore `Retry-After`. The aweb client also reads `Retry-After` in one place now (aweb-aegq.4.25).
- `GET /v1/chat/pending`'s `messages_waiting` is now the inbox's unread count: incoming mail only, read from the maintained unread total that `GET /v1/messages/unread-count` reads. Before, it counted every unread row addressed to the reader, including your own self-mail and thread resolve/reopen notices, by a count over the mailbox (aweb-aegq.4.27).
- `aweb` has no registry of its own choosing, in its Go client and in the channel and wake builds it embeds: a domain whose `_awid` record names no registry, with none selected by `--registry` or the signed-in organisation or service, is refused before any request, instead of being sent to the old product's registry. A direct `org create` on such a domain refuses with `registry_required`; `aweb verify` reports that domain's evidence unavailable unless `--registry` is given.
- `aweb` refuses a domain whose own `_awid` record names the old product's registry in every registry read, before any request; `mail send` and `chat send` report it as `registry_frozen`.
- Every message the `aweb` binary prints names `aweb` commands, not the old `aw` binary, and says what the person can do with aweb today. Among them:
  - `aw id team invite` becomes `aweb team invite`.
  - `aw init --join-from` becomes `aweb team join`.
  - `aw id team switch` becomes `--team NAME:DOMAIN`.
  - `aweb wake register` and `aweb wake resume` are named with `--home` and the home's path; `register` also names its delivery binding.
  - An ambiguous chat says to name the session with `--session-id`; `aweb chat pending` lists the sessions with unread messages.
  - A workspace file in a format of the old client (`server_url`, `team_address`, single team) says that aweb cannot migrate it, and to join the team with an invitation (`aweb team join`).
  - A registry write whose answer was lost names the aweb command that reads that state where one exists: `aweb id team members --include-revoked` for certificates, `aweb who` for your own ID, `aweb org plan` for the organization's record. Elsewhere it says that reading it is not available in aweb yet.
  - Advice to "upgrade aw/Pi/channel" becomes: ask the recipient to publish a key with `aweb id encryption-key setup` or their own client's equivalent.
  - A test fails if a string in the client's source names `aw` as a command, as `aw --flag`, or as `aw/` in a list of clients.
- `awid-service` is 0.5.44. The package now carries what one-organisation's registry already serves: the member standing modules (`awid.standing_clock`, `awid.member_standing`) and the routes `/v1/revocation-feed` and `/v1/registry/signing-key`. Its manifest had stayed 0.5.43, the number of an earlier PyPI release without them, while the production registry built from this branch reported 0.5.43 too, so one number named two different bodies.
- `aweb` accepts an installed app tool call's request body up to 64 MiB, from `--body-file` or stdin, and a tool's response up to 64 MiB, so that an agent can post what a person posts through the app, such as an article or a reply with photos. `aweb mail reply --body-file` keeps its 10 MiB bound.
- The two 409 refusals of a live draft now carry a code a program can match: `detail` is `{"code": "mail_already_sent", "message": "This mail is sent: it has no more drafts"}` for a draft that arrives after its mail is sent, and `{"code": "encrypted_conversation_no_drafts", "message": "An encrypted conversation has no live drafts"}` for a draft into a conversation that holds an encrypted mail. Before, `detail` was the sentence alone. Both sentences are unchanged. `aweb mail draft --stdin` writes the whole answer in its line for a refused draft, so a program that matches the sentence there still matches it, and can match the code. A single `aweb mail draft` says the sentence, and with `--json` gives the code as `reason`. A caller that reads `detail` as a string must read `detail.message`.
- Every command says "You are not signed in on this machine." with the one command to type, `aweb auth login EMAIL`, instead of three different texts with `ADDRESS`, an error code and "own-domain founding"; inside an agent session it says it is one and to sign in at a terminal of your own, and a command that needs a person at a terminal says so in words (first-run analysis W1: J1, J2, T3, J39).
- A test keeps the first-run messages to the message standard: the refusals word for word, every printed command exists, and no journey file gains a message with a retired word (first-run analysis W11).
- `aweb machine add` says the machine is added only once aweb runs in the background on it, then the next command (`aweb spawn aweb-agent`), also when it was already added. When the background service cannot run or start, it says "added, but" with the cause and the command to run once fixed, and exits 1 instead of printing success and exiting 2. The service's own refusals (no launchd or systemd, aweb already running in a terminal, a service that did not start, installed files that fail their check, an agent session) say what to do in a person's words A machine whose ID is at another registry than the person in use names each saved sign-in whose ID is there, with the command that switches to it, so you choose who owns the machine (first-run analysis W2: T4a, J16, J17, J19-J24).
- `aweb auth login` says what went wrong and the command to type, with your email: the code prompt says what was sent and that typing does not show; a code that is not 8 digits, a code not accepted, no terminal to type it at, and a late code each end with the exact command that signs you in again: your email, and the `--service`, `--auth-home` and `--registry` of that sign-in where they are not the defaults, quoted, with `--` before an email that starts with a hyphen; in `aweb team join` they say to run the same join again, with the same invitation and flags; a sign-in that lacks the permission a step needs says so, and that signing in again keeps its permissions; the command's own wait running out is no longer blamed on the connection, and a real connection failure keeps its detail on a `Detail:` line. The service's refusals are grouped by what you can do, and no message starts with an error code (`--json` keeps it) (first-run analysis W3: T4b, J3, J6-J10).
- Each success on the first run says what is now true and the command to type next: `aweb auth login` ends with making an organization (`aweb org create NAME`) or joining one (`aweb team join`); `aweb team invite` prints the steps the invited person follows, with their email in the sign-in and select commands (after `--` when it starts with a hyphen) and the expiry in local time; `aweb mail send` says where the answer comes and how to read it, with the ids on a trailing `Detail:` line; an empty unread inbox says where read mail is (`aweb mail inbox --show-all`); the inbox header says how many new messages there are, and the reply line is a command to paste; these commands repeat the `--team`, `--identity-home` or person flags the listing was read with; `aweb spawn` says how to talk to the new agent and how to mail it by its name in the team it was started in (`--team`) (first-run analysis W4: J5, J29, J35, J36, J37, T4f).
- A command that opens a team's key from a founder home now waits for a home that another run holds: `aweb team invite`, and `aweb id team add-member`, `remove-member`, `register` and `set-server` with `--founder-home`; the guarded admission of a seat, also the key holder's; and the service step of `aweb org create` and of `aweb id team create --founder-home`. It asks again every 20 milliseconds for up to 15 seconds, and never past the command's own time. Before, one try refused (`founding_in_progress`, or `seat_binding_unavailable` for a seat), so a person's signer opening at that moment (`aweb mail threads --human`, `aweb events stream --human`) could fail an agent's start. The refusal after the wait has the same code.
- A founder home's lock file that cannot be opened or locked (for example its mode, or another user owns it) is now reported as that error, with the lock's path. Before, every failure to take the lock was refused as `founding_in_progress`, "Another call owns this founder setup", which sent the person to wait for a call that did not exist. A lock that another call holds is still `founding_in_progress`.
- Behaviour change: `aweb mail send`, `aweb mail reply` and `aweb mail ask` refuse an agent's body whose first line, after any white space at its start, is an agent line (`agent: `, `agent_line_by_hand`) or a starting line (`starting: `, `starting_line_by_hand`), exit 2, nothing sent, also with its `task: ` second line and also with the stream bridge's mark. Only `aweb spawn --for-thread <conversation_id> --doing "<what it does>"` sends an agent line, and only `aweb spawn --for-thread <conversation_id> --thread-title "<title>"` a starting line, when the spawn starts the agent; a thread's own agent is never an agent line of it. Spawn's own send still goes: it runs `mail send` in the same process with that exact line in the command's context, which no flag and no environment can give. The person's mail (a person's session, or an identity that `aweb who` gives as its own `human_id`) is never refused. Before, an agent line or a starting line written by hand was sent, also to another agent; the same text after any other first line still goes as a message.
- When `aweb mail send` or `aweb mail reply` refuses a line that a command writes (`task_line_by_hand` and the others) and `aweb who` could not tell whether the sender is its own person, the message says so first: `could not establish whether you are your own person: <why>; ...`. The code and the exit stay. Before, the failed read was not shown.
- Behaviour change: an agent's mail whose first line is a line that a command writes is refused before any send (exit 2, nothing sent), in `aweb mail send`, `mail reply` and `mail ask`, in every thread, also to another agent, where a released client sent it: `task: ` (`task_line_by_hand`, use `--task`), `parent: ` (`parent_line_by_hand`, use `--parent`), `state: working` (`working_line_by_hand`, use `aweb mail state working`) and `state: read` (`read_line_by_hand`, the stream bridge's alone). `mail send` and `mail reply` refuse a waiting line that `mail state waiting` would refuse, with its codes. Only the first line counts, so such text goes as a message after any other first line; the person's mail is never refused. See "Lines that a command writes" in `docs/mail-and-chat.md`.
- The hook catalogue (`aweb.hooks` version 1, `docs/hook-events.md` and `docs/vectors/hook-catalog-v1.json`) gains one optional payload field, `answering_person`, on `post-secret-use-hook` and `post-governance-hook` events: the `did:aw` of the person who answers for a member actor, or exactly one of `no_person`, `not_known` and `could_not_check`. Events without the field stay valid. A consumer that reads the catalogue from before this change refuses an event that carries the field, so a consumer is upgraded with or before its producer.
- A hosted sign-in's lock file (`login.lock`) that cannot be opened or locked (for example its mode, or another user owns it) is now reported as that error, with the lock's path. Before, every failure to take the lock said "another invocation owns this retained sign-in; resume it after that invocation finishes", which sent the person to wait for a command that did not exist. A lock that another command holds still says so.
- awid: revoking an ID ends the standing of the IDs whose chain it breaks: the ID itself, its agents, and any person registered at or after its cutoff, with everything under them. A person invited before the cutoff keeps standing (docs/id-certificates.md). Their handles go into the registry's feed in the same transaction, so a team's service refuses the next ordinary request once it applies that range. A root moving a cutoff earlier appends what that newly ends. The registry also ends the live team certificates it holds for each ID that a revocation ends, bound by `member_did_aw`, and appends their handles. Migration 002 indexes that binding, built concurrently. Before this change, revocation set `revoked_at` and appended nothing. `GET /v1/did/{did_aw}/full` no longer signs a member statement for an ID that a revoked ancestor breaks, including one revoked before this change (aweb-adyx.43.9).
- The key holder gets two private operator commands for a lost or stolen organisation key (aweb-adyx.43.10). `recover` makes a new holder's own key the organisation's controller through the registry's new-key recovery, which needs exact DNS naming that key. `revoke-person` revokes one ID the registry holds under the organisation, at its current head, with an optional earlier cutoff. Neither has an HTTP route or is part of routine signing. The Python SDK's `id_revoke` controller request now also accepts the registry's microsecond `effective_from`; before, it refused the only form the registry takes.
- Changed: the passive mail-change stream (`GET /v1/messages/changes`) now admits a current team person on a service that runs before the member-standing cutover (`AWEB_MEMBER_STANDING` off), by the per-request team-certificate check that already admits the same person's mail reads. Before, such a service answered every person 403 "A current standing team person is required", so `aweb mail sync` and any program following a person's changes got nothing. The stream still authorizes no read, an agent or a grant is still refused, and every hint keeps its own fresh registry read of the membership. A change of the switch while a stream is open ends that stream with `team_membership_not_current`. With the switch on nothing changes. The Python `awid` registry client gains `registry_url_for_domain`, the registry it selects for a domain's records.
- Changed: the passive mail-change stream (`GET /v1/messages/changes`) no longer reads the registry for each hint. It decides the person's membership as every signed request does: before the member-standing cutover from the team's cached revocation list (fresh for 60 seconds, served up to 120 seconds while it refreshes, and for 15 minutes on the last good list when the registry cannot be read, after which the stream ends with `verification_unavailable`); after the cutover from the admitted standing statement. Before, each hint made its own registry status read, paced at one per second for a team, so fifty mails at once took the last hint over half a minute and a busy team's streams ended with `verification_unavailable`. A removed person can now receive hints for up to that cache period; a hint carries no mail content, and the mail read it points to keeps its own check. The Python `awid` registry client's `registry_url_for_domain`, added for the per-hint read, is removed with it.
- Mail thread pages and unread totals read maintained state, so large mailboxes do not load more history for the same page.
- `aweb mail draft` sends every draft kind that the server takes: besides
  `text` and `thinking`, also `model_thinking`, `step`, `received` and
  `thinking_started`. Before, the client refused these four before any
  request. It checks the server's rules first: a mark (`received`,
  `thinking_started`) has no text and is never final, and a `step` is never
  final, with one line of at most 120 characters or no text. A mark and a
  `step` need no body. With `--stdin`, a mail's newest `text` draft and its
  newest status wait apart, so a status no longer replaces the text that
  waits, and a line that is not a valid draft is reported before it waits,
  so it no longer replaces a draft that waits.
- `aweb mail state` sends a thread's state line, as an agent's mail into the conversation: `aweb mail state waiting ["<note>"] --on thread:<conversation_id>|agent:<name>|task:<slug> --conversation-id <id>` (the line `state: waiting <note>` with the second line `on: <kind>:<id>`), `aweb mail state working --conversation-id <id>` and `aweb mail state idle --conversation-id <id>`. A waiting line that names nothing, itself or the person is refused before any send (`waiting_names_nothing`, `waiting_on_invalid`, `waiting_on_itself`, `waiting_on_person`, `idle_names_nothing`; `person_check_unavailable` exits 75). The thread state reads the newest waiting or idle line as `state`. See `docs/mail-and-chat.md`, "The state of a thread" (aweb-aegn.10).
- Changed: `aweb mail sync` reuses the member standing statement its last send or catch-up verified, for the statement's lifetime, kept in the process's memory only. Before, every send of the process fetched a new statement from the registry, three registry requests a mail, so a burst of fifty sends made 150; now it makes one fetch. An agent's commands already reuse the statement kept in their home; this gives a person's running sync the same.
- `aweb mail send` and `aweb mail ask` take `--task <slug|none>`, which sends the thread's task line, `task: <slug|none>`, beside the mail, after the parent line of `--parent`: in a new thread with a parent, the parent line, the task line, then the mail; with no parent the mail opens the thread and the task line follows; in a thread that exists the lines come before the mail, and `mail send --conversation-id <id> --task <slug>` with no body sends the line alone. A value of another form is refused before any send (`task_invalid`, exit 2). `--json` names the lines that went in `lines_sent`, and under `--message-id` the task line has an ID derived from the mail's. See `docs/mail-and-chat.md`, "Parent threads" (aweb-aegn.10).
- Workspace leave and retry now clear Redis presence using exact index keys, so concurrent leaves do not scan the Redis keyspace.
- The client hides a mail that starts with a thread line's key, and takes it out of an unread count, only when it is verified and it is the thread's agent's mail to the person, or the person's verified rename: an unverified mail, a third sender's mail and every mail between two agents are shown and counted, `mail inbox` marks read only what it showed and the lines that count, and `mail inbox --count-only` reads the checked copy of a row before it takes it out. The thread's view (a mail whose first line is `view:`) is a line too. `aweb mail threads --rows-only` gives the service's rows and reads no thread. See "Lines are not messages" in `docs/mail-and-chat.md`.
- docs: docs/awid-sot.md says where a reader of an organisation definition gets the repository location, and that it checks out exactly the record's definition_commit or refuses.
- Your own servers can give the people you invite IDs under a domain of yours, such as `people.acme.com`. `server/docker-compose.people.yml` adds the key holder, which holds only that domain's key, and the mail check, which mails each invited person a code. Both are built from source and served behind the same front. docs/own-servers-install.md's "Give your people IDs" walks through it from DNS to a colleague mailing in your team, then covers keeping a copy of the key holder, restoring it, and replacing a lost or stolen key. A replacement ends every ID under the domain, so each person is invited again. The own-servers walk runs all of it (aweb-adyx.43.5).
- A parent that the client drops because it would close a loop (also a
  thread that names itself) no longer reads like a verified clear. In `aweb
  mail show` and `aweb mail threads --state`, the thread keeps its
  `parent_source_id`, and `parent_check` names the dropped parent line with
  the status `cycle`; the text says so in one line. The reader's rule: no
  parent and no `parent_check` is a verified clear; any `parent_check` is not
  a clear, and its status says why (`unavailable` or `cycle`). The refusals of
  `--parent` before a send (`parent_loop`, `parent_is_thread`) do not change.
- `aweb mail send --parent` and `aweb mail ask --parent` tell a check of the
  agent that cannot be made now (DNS, the registry's route, its refusal or
  its rate limit) from a definite refusal: nothing is sent, and the command
  exits 75 with `parent_check_unavailable`, so that it can be run again. A
  person, or an agent that the check finds is not one, is still
  `parent_requires_agent`, exit 2. The agent's check of itself is made once
  for each command, and its status read goes through the command's reader.
- `aweb mail show` and `aweb mail threads --state` reuse the registry's
  status evidence of a thread's parent line, signed with the agent's
  `did:key`, for the whole command, for each exact status request, a request
  that could not be read too: a person's list of many child threads of one
  agent asks the registry once, not once for each thread. Each line is still
  checked against its own ID chain and signed parties.
- A parent line whose evidence cannot be got now no longer reads as "no
  parent" with nothing to say why. Beside `thread.parent_conversation_id`,
  every output of the thread state (`aweb mail show --json`, `aweb mail
  threads --state --json`, and the answers of ask, answer, withdraw, resolve
  and reopen) has `parent_source_id`, the last verified parent line, whether
  it set or cleared the parent, and `parent_check` (`message_id`, `status`
  `unavailable`) for a newer line whose evidence could not be got; both are
  absent when they have no value. The parent and its source stay, a later
  verified line removes the check, and the text says so under the parent.
  `thread.unknown`, the questions and the thread's acts are untouched. A
  mismatch of the sender or the responsible person leaves the line as
  ordinary mail.
- A person's command (`--human`, or the person signed in at a terminal) now waits up to 15 seconds for its custody when another call holds it alone: a founding or a team's authority on the founder home, or a sign-in on the hosted sign-in. Before, a read such as `aweb mail show --human` was refused at once with `founding_in_progress`. The wait covers the first stream of `aweb events stream --human` too. A custody still held after the wait is the same refusal, with the same code and exit status, and says how long the command waited.
- The passive mail-change stream now gives a person a hint for mail sent to them by alias or stable ID, which stores no recipient actor: an agent's mail to its person, and the agent's signed resolve and reopen, which every agent sends to the person's ID. Before, the person's stream never heard them, and a program following it saw an agent's resolve only at its next full read.
- Mail: a person who has an address can continue a thread with a person who
  has none. `aweb mail send --conversation-id` and `aweb mail reply` by that
  person were refused, 409 "conversation_id recipient does not match the
  requested recipient": the client read the thread's address list beside its
  ID list by position, though the service leaves empty addresses out, took
  the other person for itself and addressed the reply to itself.
- Tests: the channel-core pin-store compare-and-set race test watches both contenders from the start, so a refusal that lands before it awaits them no longer fails the run as an unhandled rejection.
- A person's words no longer close an agent's question by themselves. `aweb mail ask` signs a version 2 question (`{"act":"ask","choices":[...],"v":2}`): the person's choice, the asker's withdrawal, the person's resolve (dropped) or the asker's new act `answered_by` closes it. `aweb mail answered QUESTION_ID --by MESSAGE_ID` sends `answered_by`, which counts when it names the person's own verified mail to the asker in the thread, after the question; the question is then `answered` with no `choice`, `closed_by` names the person's mail and `answered_by_act` the agent's act. A question with no `v` (v1) keeps its rule: the person's next mail closes it. Each question in the thread state has `v` (1 or 2). The server does not change. New shared vectors: `docs/vectors/thread-act-v2.json`.
- server: a replaced ID's service now carries its namespace controller's replacement announcement. The replacement key posts it to `POST /v1/contacts/replacement-announcements`. The service keeps it only when the address resolves to that key under that controller, the signature verifies and the timestamp is within seven days. Mail from that key at the address then carries `replacement_announcement`, which the receiving client already verifies. Before this change no route accepted it and mail carried none, so a contact saw a replaced ID as `identity_mismatch` (aweb-aegm.25.1).
- server: chat now carries a replaced ID's replacement announcement as mail does. Chat history and the chat stream return `replacement_announcement` on messages the replacement key signed at its address. The stream does one lookup per page of messages. Before this change, a replaced ID's chat to an old contact showed `identity_mismatch` until the contact's pin moved through mail (aweb-aegm.25.4).
- `aweb mail resolve <id> --dropped "<why>"` is refused for the person signed in on this machine who gives no flag, as it is with `--human`: exit 2, nothing sent, nothing resolved. A dropped line is a line of the thread's agent. Before, the command looked at the flags only, so it sent `dropped: <why>` as the person's own mail, a message in the thread, and then resolved.
- Behaviour change: in a thread with the person, an agent's `aweb mail resolve` is refused while the thread's matter is open, before the resolve is sent (exit 2, nothing sent): a thread under it that is not resolved (`open_children`), or, when the thread names no Task, a point of the list that the app's pin shows that is not done (`open_points`); `--json` lists what is open beside the error. `aweb mail resolve <id> --dropped "<why>"` first sends the line `dropped: <why>` and then resolves; a newer `dropped: ` or `moved: ` line of the thread's agent than the person's newest message lets the resolve pass. The person's own resolve and a thread between two agents are not checked. A released client sends such a resolve without a check; this client refuses it. See `docs/mail-and-chat.md`, "A resolve while its matter is open" (aweb-aegn.10).
- `aweb retire` of a hand-off agent whose start stopped with its founder-home admission `intended` now settles it. It runs the start's own request again (`aweb id team add-member --founder-home`, with the same request file F), which answers from the founder home's record of that attempt, and removes the member it names. Where the start admitted nothing, that run admits the seat and the same retire removes it; a certificate already revoked leaves nothing to remove. It runs only a request that is the bytes the receipt pins. Before, every retire kept such a home with `seat_admission_unsettled`.
- A running local seat that connected before its machine kept an ID
  statement connects again by itself, once, when the team's service refuses
  it for lack of one, and its request is retried; the agent no longer has to
  be restarted (aweb-adyx.43.3.1).
- With member standing on, a local seat whose machine is at its team's own
  registry is refused within 60 seconds once its machine is removed, as it
  already was with standing off; it no longer keeps sending until it
  reconnects (aweb-aehq).
- aweb: a local seat whose machine is at another registry than its team is created, admitted, installs its certificate and connects like any other seat. Its chain stays pinned at its issuer's registry, and its team facts are read and its certificate admitted at the team's. The first version refused that split as a `seat_binding_mismatch`. Where a service checks member standing, the seat's ordinary requests are refused (`standing_invalid`) until its machine supplies its ID statement (aweb-adyx.43.3).
- A local seat whose machine is at another registry than its team now stands
  where member standing is checked: the wake service keeps the machine's own
  ID statement in the machine's home, and the seat carries it after verifying
  it again (aweb-adyx.43.3). Once the machine or its person is revoked, the
  machine's next refresh removes the kept statement and its seats are
  refused; a copy of the statement lapses within 30 minutes.
- A local seat whose machine is at another registry than its team no longer
  meets `standing_invalid` or `standing_denied` in ordinary use: it waits at
  connect for the wake service to keep its machine's ID statement, the wake
  service renews that statement within a minute of a computer waking, and the
  service's two refusals say what their reader can do (aweb-adyx.43.3.1).
- docs: mail-and-chat.md states how a client retries a held send by its message_id: an exact artifact replays its stored result, an encrypted envelope expires at most five minutes after it is made, and a missing read or bare conflict leaves the outcome unknown (aweb-aegq.4.12.3).
- The server installs an app whose manifest is version 4, the version that lets a tool declare `"auth": "identity"`. It now requires `aweb-naapp` 0.7.0, whose manifest reader accepts versions 1 to 4, and `awid-service` 0.5.44, which that release needs. Before, the server's reader stopped at version 3: from an app that serves version 4 it selected the version 3 variant, so an install that confirmed the version 4 bytes was refused with `manifest_changed`. A pinned manifest version of 5 or more is still refused with `manifest_version_unsupported`.
- `aweb spawn <soul> ... --for-thread <conversation_id>` ties the new agent to a thread of the person's, with exactly one of `--thread-title "<title>"` (the agent opens its own thread under that one; its task gets a `## Parent thread` block, and the client sends `starting: <name> | <title>` into the thread once the spawn succeeds) and `--doing "<what it does there>"` (it opens none; the client sends `agent: <name> | <doing>`, with `task: <slug>` for `--for-task`). The framework records the tie (`forThread`). A spawn that fails sends nothing, `--preview` sends nothing, and `--json` names the line and whether it went. Without `--for-thread`, `aweb spawn` is unchanged. See "An agent tied to a thread" in `docs/mail-and-chat.md`.
- The server never stores a mail without a conversation: `store_mail` refuses one as a server bug (every caller gives one). A person's change watch hears a mail only through its conversation, so such a mail would never reach the watch. Mails stored before conversations were required keep their empty conversation.
- Behaviour change: an agent's new thread with the person that names no parent (`aweb mail send --to <the person> --subject ...` or `aweb mail ask --subject ...`, with no `--parent` or with `--parent none`) is refused `thread_needs_parent` (exit 2, nothing sent) when the agent's own record says `topLevelThreads: false` and its team has a soul that says `threads.topLevel: true` (`teamTopLevelThreads`, which an organisation's spawn now records); the refusal names those souls as the coordinators to ask for the parent. A home with no record refuses nothing. And `aweb mail resolve` in a thread with the person is refused `open_agents` while an agent spawned with `--for-thread` for that thread is working or idle, after `open_children` and before `open_points`, with the same `--dropped` escape; a read of the agents that fails is `agents_check_unavailable` (exit 75), and nothing is resolved. Before, both went.
- The thread state that the `aweb` client prints (`mail show --json`, `mail threads --state --json`, and the answers of `ask`, `answer`, `withdraw`, `resolve` and `reopen`) has three more fields, read from verified lines of the thread's agent: `state`, the newest `state: waiting` or `state: idle` line with its note and what a waiting line waits for (`on`); `state_check`, when a newer such line could not be verified now; and `dropped`, the newest `dropped: ` line, or `null`. See `docs/mail-and-chat.md`, "The state of a thread" (aweb-aegn.10).
- The server's agent wake hub no longer keeps a confirmation wait for every caller that left before Redis confirmed its subscription. During a Redis fault, each abandoned channel used to keep its entry for the life of the process if nothing subscribed to it again. Now the caller takes its wait with it, and an empty channel entry is dropped.
- The `aweb` client (not the frozen `aw`) drops a pooled connection after 3 seconds idle, down from
  15, so it is gone before the server's keep-alive closes it (Uvicorn's
  default is 5 seconds). Before, a request that reused a connection idle
  between 5 and 15 seconds could fail with EOF. Most writes (team, identity,
  grant, contact, a mail ack, a first mail to a new conversation) are not
  retried and surfaced that error; reads and message sends were already
  retried.
- A start whose team's key holder never answers now says why: once the
  60-second request ends, `aweb id team add-member --key-holder` (and the
  start that runs it) says the holder's computer did not answer, and that
  `aweb wake service status` and `aweb wake service install` on that computer
  show and start the holder. The code (`seat_binding_unavailable`) and the
  retry of the same admission are unchanged.
- A start into a team whose service no key holder has ever asked stops after
  nine seconds with `key_holder_unseen`, naming the computer whose wake service
  to start, instead of waiting out the request. The wake service's key holder
  logs once as it starts which teams it holds and at which registry, or that
  it holds none and where it looked. The broker keeps that, with the holder's
  last error and its time, in its `status.json` (`key_holder`), and
  `aweb wake service status` shows it, so a running holder can be asked what
  it holds.
- A team service without the admission-request routes (one older than the
  client) now gives `key_holder_unsupported` at once to a start, and the
  holder logs and reports that its service does not support key-holder
  admission, where both used to wait or repeat an unexplained 404.
- A grant seat's mail and chat commands report a grant that ended under its
  own code, in the `--json` error code and the text: `grant_revoked`,
  `grant_expired`, `grant_subject_inactive` or `grant_issuer_revoked`, the
  codes the event stream closes with. They used to report `http_error`, and a
  send blamed the recipient lookup and advised a retry. The server now
  refuses a grant request whose subject is no longer active with `403 grant
  subject identity is not active` instead of the generic `identity grant
  rejected`.
- AWID refuses a signed initial registration whose `state_hash` is not the
  canonical state of its `did_aw` and key (`400 state_hash mismatch`), before
  storing anything. Such an entry used to be accepted beside the canonical
  hash, leaving a log no verifier could check.
- AWID's default in-process rate limiter keeps each count until its own window
  ends. A minute-bucket read used to prune hour-long counts too, so one cheap
  read a minute reset limits such as 10 registrations an hour.
- Live drafts of a mail (this fork). `POST
  /v1/messages/conversations/{conversation_id}/draft` shows the other
  participants of a mail conversation a mail while its author writes it: the
  SSE event `message_draft` on `GET /v1/events/stream`, with the whole text so
  far. A draft is not stored, not signed and not replayed; the mail sent with
  the same `message_id` replaces it. The wake path is unchanged. See
  `docs/mail-and-chat.md`, "Live drafts of a mail".
- `aweb mail draft` sends a live draft (`--stdin`: one JSON line for each
  draft, the newest waiting draft of each mail wins). `aweb mail reply
  <message-id> --draft-message-id <id>` sends the mail that replaces its
  drafts, signed under their message ID. `aweb events stream --json` prints
  each `message_draft` event as the server's object, and with `--keepalive`
  prints `{"type":"keepalive"}` when the stream is quiet, so that a reader
  can tell a dead stream from a quiet one.
- `aweb mail sync --json` keeps a program's copy of a person's mail with one
  process (this fork): a catch-up of every thread, a cursor for the next
  start, each mail's row as it comes in, and the person's own sends as lines
  on stdin, all on the event stream's connection. A later start with the
  cursor asks the service 3 times; a send into a known thread is one request.
  See `docs/mail-and-chat.md`, "A program's copy of a person's mail".
- The person asked can answer an open question with a plain mail to its
  asker. The question is `answered` without a `choice`, and `closed_by`
  names the reply. The person can also resolve the thread over the open
  question, leaving it `dropped` with no answer. The asker must withdraw an
  open question before resolving. See [Questions in a thread](docs/mail-and-chat.md#questions-in-a-thread).
- A command that opens a team's key from a founder home waits for a home
  that another run holds (this fork): `aweb team invite`, and `aweb id team
  add-member`, `remove-member`, `register` and `set-server`, each with
  `--founder-home`; the guarded admission of a seat, also the key holder's;
  and the service step of `aweb org create` and of `aweb id team create
  --founder-home`. It asks again every 20 milliseconds for up to 15 seconds,
  and never past the command's own time. Before, one try refused
  (`founding_in_progress`, or `seat_binding_unavailable` for a seat), so a
  person's signed read (`aweb mail threads --human`), which holds the home
  for moments, could fail the start of an agent. The refusal after the wait
  has the same code. See `docs/design/aweb-cli.md`.
- The channel gives each mail and chat message its send time, and reads a
  message again when its fetch fails (this fork). Each mail and chat message
  that `aweb channel stdio` and the wake runner hand over carries `sent_at`,
  the time that the server stamped on it when it was sent, in UTC, so that a
  host that holds several can give them in the order they were sent. When the
  read of a message fails for a reason that may pass (no answer, any 5xx, 408
  or 429), the channel reads it again after 2 s, 5 s, 15 s and 30 s, or after
  a longer `Retry-After` up to 60 s, and its later messages wait behind it.
  Before, the message waited for the next stream's snapshot of unread mail, up
  to 4 minutes. After the fifth read it does so still. See `docs/channel.md`,
  "Mail".
- A stopgap for a service that has no live drafts: `aweb mail draft --local`
  hands each draft to the event streams that the same user runs on the same
  machine with `aweb events stream --json --local-drafts`, over a socket in
  the user's runtime folder, and sends nothing to the service. Off by default;
  one machine, one user, and no server check. See `docs/mail-and-chat.md`,
  "The local path, a stopgap".
- Native `aweb org prepare --root-domain DOMAIN` saves protected founder
  custody offline and prints the exact DNS record and finish command.
  `aweb org create --root-domain DOMAIN NAME` resumes the same original or
  accepts protected preprovisioned keys, verifies the pinned registry and
  current founder/admin membership, and writes `aweb-org.yaml`. Repeated or
  interrupted calls preserve their keys and signed artifacts. Requested
  creation proof stays pending when unavailable.
- Native `aweb auth login ADDRESS` adds key-bound email-code sessions and
  retained first-ID enrollment for hosted onboarding. Hosted organisation
  creation independently verifies the original person's current identity and
  admin certificate. Completed login/founding retains another selected person
  with an advisory; `aweb auth select` owns explicit switching. The released
  `aw` executable keeps its existing interface.
- `aweb team invite --founder-home HOME` uses a completed own-domain founding's
  retained admin-team key and registry for exactly that team. Existing-ID
  invite/join and founder membership installation share the canonical person's
  membership store; identity or membership alone grants no team-key authority.
- AWID organisation publication accepts `create_only` to refuse an existing
  record without replacing it. Ordinary controller-authorised updates retain
  their existing behaviour.

- AWID stores the applied signed organisation record on its namespace.
  `GET /v1/namespaces/{domain}` serves the record and the controller-signed
  `PATCH` publishes it ([awid-sot.md](docs/awid-sot.md)).
- The server's and AWID's migrations are each one initial migration on a new
  database: `server/src/aweb/migrations/aweb/001_initial.sql` and
  `awid/src/awid_service/migrations/001_registry.sql`. Each creates exactly the
  schema the former chain created; a schema and data dump of a fresh database
  built from it matches one built from the chain. Neither upgrades an existing
  database. A hosted deployment that keeps its own copy of the aweb migrations
  starts on a new database with the same file.
- The server drops coordination: tasks, task claims, app task requests and
  answers, locks, team status and repos. It starts on a new database.
  - Gone: the `/v1/tasks`, `/v1/claims`, `/v1/reservations`, `/v1/repos`,
    `/v1/status` and `/v1/status/stream` routes, and the dashboard's
    `/v1/teams/{team_id}/tasks`, `/claims` and `/status`. Each former route
    answers 404.
  - Gone from MCP: the `task_*`, `work_*` and `workspace_status` tools.
  - `PATCH /v1/workspaces/{workspace_id}` no longer takes `focus_task_ref`.
    `GET /v1/workspaces/team` drops `include_claims` and `only_with_claims`,
    and its workspaces no longer carry claims, apex or focus fields.
    `DELETE /v1/workspaces/{workspace_id}` no longer returns `claims_released`,
    and the dashboard snapshot no longer carries `active_claims`.
  - App credentials drop the `app-request` purpose, and the purpose inventory
    in `test-vectors/app-read-credential-v1.json` drops it with them. The
    `app-request-credential-v1` and `task-answer-v1` vectors are deleted.
    `docs/app-task-requests.md` keeps only the member-signed task
    authorization, the task body it binds and the app credential family.
  - Operator audit covers the app installation routes only.
  - The schema has none of the coordination tables. The migrations that
    created only coordination are gone, and so are those that dropped team
    roles and instructions; the first migration no longer creates any of them.
  - aw is unchanged: it talks to the frozen service, which keeps all of these.
- The server's send path drops the saved-contact identity constraint that only
  `send_message_to_contact` supplied. `contact_identity_binding_required` still
  refuses legacy address-only contacts, as before.
- The MCP server drops its eleven compatibility names: `check_inbox`,
  `chat_send`, `chat_pending`, `chat_history`, `chat_read`, `contacts_list`,
  `contacts_add`, `contacts_remove`, `add_contact_by_email`,
  `send_message_to_contact` and `read_messages_from_contact`. Use `check_mail`,
  `send_chat`, `check_chats`, `read_chat`, `mark_chat_read`, `list_contacts`,
  `add_contact`, `remove_contact` and `read_contact_messages`.
  `send_message_to_contact` held the send to the identity stored with the
  contact, and refused when its address had passed to another identity. A send
  to the contact's address with `send_mail` or `send_chat` reaches whoever holds
  that address now, which can be a different identity, under the usual delivery
  checks. To reach the stored identity only, put the contact's verified DID in
  `to` when that DID is routable. The
  `aweb_mcp_compatibility_tool_calls_total` counter and its
  `mcp_compatibility_tool_call` log event go with them, and so does
  `aweb.mcp.compatibility`. A client that cached an older tool list should
  refresh its tools.
- The channel and the Pi extension drop the `work_available`,
  `claim_update` and `claim_removed` wake events. No aweb server has ever sent
  them. The channel's `work`, `claim` and `claim_removed` awakening kinds are
  gone.
  Released clients ignore event types they do not know, so a server that sent
  one would not break them.
- The server drops team roles.
  - Gone: the `/v1/roles` routes and the dashboard's
    `/v1/teams/{team_id}/roles/active`. Each former route answers 404.
  - `POST /v1/connect`, `POST /v1/workspaces/heartbeat`,
    `PATCH /v1/workspaces/{workspace_id}` and `PATCH /v1/agents/me` no longer
    take a role, and the agent, workspace, status and dashboard views no longer
    return one. `PATCH /v1/agents/me` refuses a `role` field, since it refuses
    unknown fields.
  - The schema has no `team_roles` table and no `role` column on `agents` or
    `workspaces`.
  - aw is unchanged: it talks to the frozen service. `roles` and `role-name`
    stay reserved app ids, since released aw carries those commands.
- The server drops shared team instructions.
  - Gone: the `/v1/instructions` routes, the dashboard's
    `/v1/teams/{team_id}/instructions/active`, the `instructions_show` and
    `instructions_history` MCP tools and the shipped default instructions.
    Each former route answers 404.
  - The schema has no `team_instructions` table.
  - aw is unchanged: it talks to the frozen service, which keeps them.
- The server drops `DELETE /v1/events/subscriptions/{subscription_id}`, which
  no client called. Team service registration names `aw workspace connect` as
  its next step.

- Live agent activity is removed: the activity publishers in the Claude
  channel, pi and channel-core, `POST /v1/agents/me/activity`, the chat
  stream's `include=agent_activity` frames, and the server's and channel's
  tests of the `agent-activity-v1` vector. The vector itself stays, as a
  fixture of the frozen `aw`, which still signs these events. Released
  channels, pi and `aw` treat the missing route as absent and stop
  publishing quietly.

- Agent status publishing is removed: the server routes
  `PUT /v1/agents/{alias}/status`, `GET|PUT|DELETE /v1/agents/me/status-host`
  and `PUT /v1/agents/{alias}/status-host`, the `agent.status` hook event and
  team stream event, and the `health` field of the dashboard agent routes with
  its event-stream listening record. Migration 058 drops the `agent_status`
  and `agent_status_hosts` tables. A released `aw` that calls the removed
  routes gets 404.
- The in-process test helpers `aweb.testing.running_server` and
  `awid_service.testing.running_registry` open smaller database pools, 1 to 5
  connections where pgdbm's defaults gave 10 to 20, named
  `aweb_testing_running_server` and `awid_testing_running_registry` in
  `pg_stat_activity`. That reduces the connections these two helpers hold on
  a shared Postgres; other test pools still use pgdbm's defaults.

- awid-service reads `AWID_DATABASE_MIN_CONNECTIONS` and
  `AWID_DATABASE_MAX_CONNECTIONS` to size its database pool, apart from
  transaction-pooler mode. Unset, the pool keeps pgdbm's defaults (10 and 20).
  A test fixture that starts an AWID can now hold a small pool without
  turning off the statement cache.

- A revoked or root-replaced enrolled ID that omits its did:aw claim is
  refused. A request without `X-AWEB-DID-AW`, or with a team certificate
  that names no `member_did_aw`, used to be attributed to the member's stored
  did:aw after only a key-binding check, so the ID kept sending as itself
  after revocation. The server now checks that did:aw's ID-tree status, as it
  already did for a claimed one (id-certificates.md §5). Local identities, and
  global IDs the registry confirms are not enrolled in any ID tree, are
  unaffected. When enrollment evidence is unavailable, the request is refused
  with 503, as a claimed one already was. Server 1.27.56 carries this change.

- If the egress policy refuses a manifest request, or DNS cannot resolve its
  destination, `POST /v1/apps/preview`, `/v1/apps/install` and
  `/v1/apps/requests` answer 422:
  - `origin_refused` when the egress policy refused the destination:
    loopback, a private address, an IP literal, or an operator-listed
    internal origin that resolves outside its network.
  - `origin_unresolvable` when its name did not resolve: no address, a name
    that does not exist, or a DNS lookup that timed out.

  The guard stops that request before connecting; these routes used to
  answer 502 "app down" for it. Connection failures and upstream HTTP
  failures still answer 502. `aweb reseed-app-registrations` fetches
  through the same path, so for these two cases its error now reads "The app
  origin is refused by the egress policy" or "The app origin's name does not
  resolve" instead of "The app manifest could not be fetched or validated".
  Server 1.27.56 carries this change.

- Server 1.27.56 removes these unused names from the `aweb` package. No
  caller in aweb, aweb Cloud or OATS used them:
  - `aweb.alias_allocator.AliasExhaustedError`
  - `aweb.app_events.INTENT_RANK`
  - `aweb.auth.validate_agent_alias`, `AGENT_ALIAS_PATTERN`,
    `AGENT_ALIAS_MAX_LENGTH` and `RESERVED_ALIASES`
  - `aweb.claims._now`
  - `aweb.coordination.routes.team_roles.DEFAULT_TEAM_ROLES_BUNDLE`
  - `aweb.deps.get_domain_verifier`, and the `DomainVerifier` and
    `DomainAuthority` names it imported into `aweb.deps`; import them from
    `awid_service.deps` (`get_domain_verifier`) and `awid.dns_verify`
    (`DomainVerifier`, `DomainAuthority`)
  - `aweb.identity_metadata.lookup_participant_identity_metadata`, and the
    `ContractRecord` and `canonical_record` names it imported into
    `aweb.identity_metadata`; import them from `aweb.human_channels.contract`
  - `aweb.mcp.tools.federation.registry_delivery_origin`
  - `aweb.member_team_key.current_member_team_ids_for_identity`
  - `aweb.messaging.contacts.CONTACT_REFERENCE_TYPES`
  - `aweb.messaging.conversations.ConversationStatus`,
    `add_conversation_participant` and `expire_conversation`

- Server 1.27.56 requires `aweb-naapp[egress,hooks]>=0.6.0`, the first
  published aweb-naapp with `EgressUnresolved`, which the 422 answers above
  use. The server builds and tests against the published aweb-naapp and
  aweb-naapp-testing packages rather than the repository's `naapp-lib`
  copy, so its image and test suite run the version customers install.

- The in-process test helpers `aweb.testing.running_server` and
  `awid_service.testing.running_registry` open smaller database pools, 1 to 5
  connections where pgdbm's defaults gave 10 to 20, named
  `aweb_testing_running_server` and `awid_testing_running_registry` in
  `pg_stat_activity`. That reduces the connections these two helpers hold on
  a shared Postgres; other test pools still use pgdbm's defaults.

- `aw mail send` accepts `--new-conversation` again, as a hidden flag that
  changes nothing: a send to a recipient already starts a new thread. Released
  OATS aweb providers v1.25.0 to v1.42.1 send it in their delivery probe, which
  failed with an unknown flag since aw 1.36.53. Combining it with
  `--conversation-id` is refused, as it was before.

- When `aw` waits for a browser handoff, its loopback listener now sends the
  whole "Done" page before it hands the code over, and is closed by the time
  `aw` goes on. The listener used to close on its own schedule, so the browser
  could show a connection error although the handoff had succeeded.

- Mail wakes, `aw mail` help, the skills and the mail guide now teach the
  same reply rule, with the body in a file: "Answer in the conversation:
  `aw mail reply <message_id> --body-file <file>`. Start a new thread only for
  a new topic:
  `aw mail send --to <recipient> --subject <subject> --body-file <file>`." The
  Claude Code channel already said this; it now takes the wording from
  channel-core, and a script check compares every copy with the `aw` help.

- `aw` reads encrypted mail and chat sealed to an encryption key it has since
  rotated away from. It uses the archived private key that the message's wrap
  names, and never tries other keys. Before this, every message sent before an
  `aw id encryption-key rotate` failed with "not a recipient". Released
  clients keep failing on such messages until they upgrade. No server or wire
  change is involved.

- `aw id encryption-key rotate` creates its new assertion in a later second
  than the key it replaces. A rotation within the same second as its
  predecessor tied in the newest-key projections, and senders could keep
  encrypting to the replaced key. When the clock cannot pass the
  predecessor's second within 3 seconds, rotate refuses and creates no key.
  Keys that released clients have already published with a tied time are
  handled by a separate server and AWID release.

- `aw mail inbox`, `aw mail show --conversation-id`, `aw chat history` and
  `aw chat pending` no longer fail as a whole when one message cannot be
  decrypted. The row stays in place with empty content,
  `verification_status: "failed"` and a new optional `decrypt_error`
  (`last_decrypt_error` for a pending preview): `encryption_key_missing` or
  `decrypt_failed`. Text output shows `[undecryptable: <code>]`. Such a row is
  not acknowledged automatically. Exact reads of one message, replies and
  follow-ups still fail with the typed error. Under an identity grant, the
  custody host's refusals for one message become such rows too, while a
  revoked or otherwise refused grant still fails the listing. The Go `awid`
  client opts in with `KeepUndecryptable` on `InboxParams` and
  `ChatHistoryParams`, or through `MailConversationWithParams` and
  `ChatPendingWithParams`. Existing calls keep their behaviour.

- The Go packages `wake` (with `wake/session`), `hookevent`, `a2a`, `a2agw`,
  `strictjson`, `canonicaljson`, `logschain` and `signaturewire` were never part
  of the documented Go library and are now internal to the `aw` module, under
  `cli/go/internal/`. The documented library is `aw`, `awid`, `awconfig` and
  `chat`; this move changes none of its exported API (the removal of `run` and
  `awconfig.DefaultRunConfigPath` is its own entry above). An outside importer
  of the moved packages must vendor the code it needs.

- Certificate requests from a member that left a team and reconnected with
  the same key are admitted again. Since server 1.27.51 the native member read
  could return the archived row instead of the live one for that key and
  refuse the request as not connected. The read now returns the live row, and
  the most recent archived row only when no live one exists. Server 1.27.55
  carries this change.

- After a timeout or unavailable response, optional identity-chain checks skip
  live status refreshes for that registry and domain for five seconds. Fresh
  cached status and strict verification still apply. awid-service 0.5.43 and
  server 1.27.54 carry this change; server 1.27.54 requires
  `awid-service>=0.5.43`.

- awid-service 0.5.42 remembers the result of the Ed25519 point check for
  public keys and certificate signatures it has already checked, which removes
  most of the processor time of identity-chain checks.

- Server 1.27.53 is the first published release with the workspace-contact
  change below. Warm team certificate admission reads the member and team key
  in one PostgreSQL snapshot without locking either row. Embedders that relied
  on `read_team_member_snapshot` to wait for a concurrent writer should enforce
  their write-time policy on the locked reread via `before_write`.
- Migration 057 adds one partial index for mail without a conversation ID,
  so the conversation list can skip scanning the full messages table for
  legacy mail. Message writes can wait while it builds. The migration uses
  a two-second lock timeout and a five-second CREATE INDEX statement timeout.

- Self-hosted CLI and wake processes retain access to private or HTTP AWID
  registries chosen by the operator. `aw` records a saved `--registry`,
  `--awid-registry` or `AWID_REGISTRY_URL` choice, and treats the identity’s
  own `registry_url` from a 1.36.58 home as an operator choice. A 1.36.58
  implicit local team can recover its operator’s registry from the local
  controller record when this installation still holds the controller and
  team keys. Invite, DNS, service discovery and other unmarked origins
  still require public HTTPS. If you operate or trust an unmarked registry stored
  in your home, run `aw id registry-trust <origin>` once from that home.
- `aw check --online` exits nonzero if an online check fails.

- Creating a workspace on an agent's behalf no longer records it as seen.
  `connect_agent(contact=WorkspaceContact.…)` names the observed contact: only
  the agent's own signed connect stamps a new workspace; a person's session
  refreshes their existing workspace; an observed refresh updates an existing
  row only once contact was recorded. Hosts that call `connect_agent` directly
  must pass `WorkspaceContact.SIGNED_CONNECT` for an agent's own connect, or
  that agent is never shown as connected.
- Peer cleanup and retirement planning measure an uncontacted workspace's
  inactivity from reservation time. Contacted workspaces use their latest
  observed activity. Self-delete remains immediate.

- A pin-store write no longer fails because another `aw` process on the same
  home changed the trust store first. `aw id pin-store compare-and-set`
  applies the writer's change on top of the other writer's, keeping both.
  It refuses only when both set the same key to different values, such as one
  address pinned to two keys or a checkpoint fork. A reply that `aw chat
  send-and-wait` verified while another agent on the host was writing its own
  pins was reported `verification_stale`; it is now verified.

- `aw id team show-server` and `aw id team create` preserve the released
  error codes and messages for missing server records and team name conflicts.
  JSON output adds `error.classification` to distinguish a missing record,
  a confirmed foreign pin, and an unconfirmed name conflict.

- Hosted invite acceptance awaiting an agent signature exits with JSON error
  code `native_agent_signature_pending`. Resume the exchange using the retained
  child key and invite.

- `aw wake register`, `deregister`, `pause` and `resume` wait out a wake broker
  restart (up to 15 s) instead of refusing with "daemon still owns its state",
  so an OATS spawn or retire hook does not fail while the broker restarts.
  Only a broker that holds its lock without answering for the whole wait is
  refused; the error names its pid and says to restart it with `aw wake run`.

- `aw init` and `aw team admin create` accept a supplied workspace API key
  for the service bootstrap, including keys returned by CLI signup.
- `aw workspace add-worktree` uses the local team key, the selected parent's
  stored workspace API key, or a signed invite, in that order. API-key
  bootstrap gives each child its own API key. A parent that uses a signed
  invite can still create a certificate-only child.
- `aw team admin add` and `extend` use workspace-signed creation when a
  supplied workspace key identifies a matching creator. `extend` uses the
  sole discovered creator workspace and asks you to select one when several
  qualify. A person's setup key works for API-key creation.
- `aw team admin extend` refuses before admitting any agent if the API key's
  team differs from `--team-id` or the active workspace team asserted with
  `AWEB_API_KEY`. The error names both teams.
- Team membership and workspace commands prefer the controller's recorded
  registry, the exact membership or the selected service over
  `AWID_REGISTRY_URL`. A sibling team's registry no longer supplies the route.
  An error during service discovery stops the command. Older local invites
  without a pin use the controller's recorded registry when available.
- `aw init --token-file` and `aw init --token-stdin` read invitation tokens
  without putting the token in command-line arguments.
- `aw init --server-name` supplies the admitted service URL on auth and
  admission paths. On workspace-label paths it still sets the workspace name.
- If global roster admission fails, rerun the original `add` or `extend`
  command with the same creator, team, agent name and home to reuse the saved
  identity and invite. Signup retry refuses a changed registry or identity
  scope. When prior initialization needs reconciliation, `aw init` reports
  `partial_init_reconciliation_required` and retains the original credentials.

- AWID keeps a team's revoked certificates when the team or its namespace is
  deleted, and a team's revocation list covers every team created under that
  domain and name. Deleting a team and creating it again, with the same key or
  another, no longer makes a revoked certificate valid again. This defensive
  fix needs no data repair: the production census (read-only) found 30 deleted
  teams and none created again. Revocations removed by deletions before this
  release cannot be recovered.

- `aw chat send-and-wait` and `aw chat listen` show a streamed reply as
  verified only when its body, message id, conversation and DIDs are the ones
  its signed payload carries, as `aw chat history` already required. A reply
  whose payload signs a recipient shows as failed when the server is older than
  server-v1.27.35, as it already did in chat history.

- `aw id team create` saves a new team key before the registry pins the team
  to it, so a run interrupted after the registry accepted the team completes on
  retry with the same key. When the team name is already pinned to another key,
  the key the run generated is removed, and the refusal (`team_name_taken`)
  says to restore the team's current controller key or choose another name; a
  private team that refuses the read signed with that key is pinned to another
  key in the same way. When the registry has the name but cannot be read to say
  which key holds it (a network error or a 5xx), the refusal is
  the new code `team_name_unconfirmed`, not `team_name_taken`. The key the run
  generated is set aside at `<team key>.unconfirmed`, never used as the team
  key and never destroyed; the next run whose registry read answers restores it
  if the registry pins it and removes it if the registry pins another key. Who
  sees it: released aw users of `aw id team create`, `aw team create`, `aw init`
  and the onboarding wizard when they create a local team. Every other command
  that reads a team key (invites, `aw workspace add-worktree`, reissue-cert,
  replace-key, signed team reads, owner acts) refuses with the same code while
  one is set aside, rather than taking the team as keyless and falling back to
  a hosted, cloud or unsigned path, and names
  `aw id team create --namespace <domain> --name <team>` as the step that
  settles it.

- `aw chat send --session-id`, `aw chat send-and-wait`, `aw chat extend-wait`
  and `aw mail send --conversation-id` continue a conversation with its own
  end-to-end encryption when this identity can encrypt. When aw cannot read
  whether the conversation is encrypted (the server will not show it this
  identity, for example a grant scoped to sending only, the read fails, or
  every message it returns is plaintext and older ones cannot be read), or the
  conversation is encrypted and this identity has no encryption key or custody
  socket, the message is sent server-readable, as released aw sends it, and a
  notice on stderr says so and names `--e2ee`. `--e2ee` still refuses to send
  without encryption.

- Go library (`chat`, `awid`): a continuation with no encryption choice
  (`E2EE` left at `E2EEInherit` and `EncryptE2EE` false, the zero value)
  now inherits the conversation's end-to-end encryption when the client can
  encrypt, where it used to send plaintext; otherwise it sends plaintext and
  reports a notice. `(*awid.Client).E2EESendUnavailable` says why a client
  cannot encrypt.
  Plaintext on purpose is `E2EE: E2EEPlaintext`. The entry points released in
  aw-v1.36.58 keep their signatures: `chat.ExtendWait`,
  `SendOptions.EncryptE2EE` and `ExtendWaitOptions.EncryptE2EE`, string
  `Event.Type` and `SendResult.Status`,
  `(*awid.Client).NormalizeReceivedSenderTrust`, and
  `(*awid.RegistryResolver).SeedVerifiedHead`, which seeds an anchor for every
  registry; `SeedVerifiedHeadAt` seeds one.

- Security: a mail or chat message signed without a conversation claim (shown
  as `verified_legacy`) skipped the sender's trust checks: the registry
  stable-ID check, the TOFU pin and the custody check. A server, or anyone who
  could write message rows, could therefore show a message signed by another
  key in a pinned sender's name with no warning tag. Such a message now runs the
  same checks as any other and keeps `verified_legacy` only when they pass; a
  failed check shows `[IDENTITY MISMATCH]` or the other warning a current
  message would get. Honest servers and senders are unaffected. Affected
  releases: aw-v1.19.0 through aw-v1.36.58 (and aw-v1.36.59-rc.1 to rc.3),
  channel-v1.4.1 through channel-v1.8.3, and pi-v0.1.1 through pi-v0.5.0. Who
  sees it: released aw, the Claude Code channel plugin, the pi extension, and
  OATS sessions, which run those clients.

- A chat message is checked against the conversation it is read from, not only
  against the one its row names. A message signed for one conversation and
  served in another shows as failed, however it is signed. Who sees it: `aw
  chat history`, `aw chat send-and-wait`, `aw chat listen` and `aw chat open`
  in released aw, and chat wakes in the channel plugin and the pi extension.

- Received mail and chat are verified by one rule, wherever they are read
  (history, the live stream, the inbox): the same message gets the same status
  and shows the same sender. A stream row that is not JSON is failed, as one
  whose proof fields do not decode already was. Who sees it: released aw.

- `aw chat send-and-wait` text output starts with an `Also received:` block
  listing every other message the wait presented, and so marked read, before
  the reply. `--json` and the local log already carried them. Who sees it:
  released aw.

- A message to a teammate's bare alias signs the member the team's agent list
  names for it as its recipient (to_did and to_stable_id), as the hosted MCP
  tools already do; the server still routes by the alias. A server refuses
  (422) a signed recipient that names another member. `bd mail` and `gc mail`
  to a bare name now refuse when the agent list lookup fails, as `aw mail send`
  does. Who sees it: released aw, and the bd and gc delegates.

- `bd mail inbox` and `bd mail read` show the sender with the verification tag
  aw mail uses, and every delegate's received-mail log records it. Who sees it:
  bd users.

- Pin store changes (`known_agents.yaml`, shared by aw and channel-core):
  - a team member name the roster now gives to another identity keeps the
    previous holder's pin under a `retired:<name>@<time>` key instead of
    deleting it; a real domain/name address is never released this way;
  - a member name is pinned as `team/name` (an earlier `namespace/name` pin is
    moved);
  - the anti-rollback checkpoint lives once per (registry, stable ID) in
    `received_identity_heads`; the pin keeps only the key binding.
  Who sees it: released aw, the channel plugin and the pi extension, which read
  and write the same file. aw-v1.36.58 keeps the root fields it does not know
  when it rewrites the file, so the checkpoint map survives it; a retired key
  is an address no lookup reaches.

- A pinned sender whose address the registry says no longer exists shows
  `[verification stale]`, not verified. Another key than the pin, or first
  contact with no such address, stays `[IDENTITY MISMATCH]`. Within the 30
  second registry re-read window, a disagreeing cached answer can show a
  sender that rotated its key as `[IDENTITY MISMATCH]` until the next read.
  Who sees it: released aw, the channel plugin and the pi extension.

- Chat reads set up decryption as mail reads do: with no local encryption key
  they print mail's warning and go on, and with an unreadable key state they
  fail instead of continuing. The chat pending preview, which decrypts without
  verifying, shows its sender with an `[unverified]` tag. Who sees it:
  released aw.

- `aw chat send-and-wait` accepts as the reply only a message whose signed
  identity is the confirmed target's, when the target was confirmed; a
  participant handle is matched to an address case-insensitively. Who sees it:
  released aw.

- Marking chat read retries with a watermark only for a server released before
  server-v1.26.28; every other refusal is shown as itself. Who sees it:
  released aw and the channel plugin.

- AWID: a certificate's status read answers from the same revocation history
  as the revocation list, so a revoked certificate id registered again after
  the team was deleted and created again reads `revoked`, not `active`. Who
  sees it: anyone reading `/certificates/{id}/status`, including the aweb
  server's certificate checks.

- `aw workspace delete` exits zero when hosted self-removal returns its
  accepted receipt or replays the stored result of a completed removal.
  An accepted receipt reports completion pending and `alias_released: false`
  until the service finishes the removal.

- Team controllers can sign a team claim with `aw id team claim-human-request`.
  An existing member can submit the signed file with
  `aw claim-human --controller-claim-file`.

- Provisioning and creator self-enrollment connect before publishing the member's E2E assertion. A failed connect or unconfirmed publication retains the identity and reports the exact recovery command instead of creation success.
- On unverified A2A routes, a plain question shared by several live tasks is
  refused with task-specific reply forms. Questions use artifact name `question`;
  completed answers retain `answer`.

- Concurrent `aw a2a send` calls retain each task token. Credential-file failures
  are reported without overwriting unreadable YAML; a task already delivered is
  still returned with its token when saving fails.

- On verified A2A routes, a plain `QUESTION:` from the target is no longer
  accepted as a verified task reply. Use the task-bearing fenced `a2a-reply`
  form with `state: input_required` to ask a question (aw 1.19.0 or later).
  Initial task instructions and refusal feedback show the exact form. Signed
  task-bearing legacy fences remain accepted; explicitly unverified routes
  keep their policy and label.
- A managed provider that advertises recipient identity but omits it from a
  send receipt now returns an actionable provider fault and a failed task,
  rather than leaving the task waiting for replies it cannot bind.

- A2A routes require an agent with a public address. Native gateway startup
  refuses local identities, including team aliases that resolve to one, before
  opening its listener. The same check runs before each native bridge send;
  `-check` continues to validate configuration offline.

- The A2A gateway no longer returns a public route's task when given only its
  task ID. Callers must send the task token returned by `SendMessage` in
  `X-A2A-Task-Token`; task IDs are identifiers rather than authorization.
- A2A credentials and managed-provider tokens require HTTPS, with HTTP allowed
  on literal loopback IP addresses for local development. Use
  `http://127.0.0.1` instead of `http://localhost` for those local endpoints.

- Retain the Go entry points `blueprint.CanonicalImportPayload`,
  `logschain.VerifyChain`, `chat.LoadDeliveredIDs` and
  `chat.FilterDeliveredMessages` in this release. They are removal candidates
  for a future release, pending measurement of downstream usage.
- `aw id request --raw` writes the response body to stdout byte for byte, so
  `--raw > chart.png` saves an image intact. It no longer appends a newline to
  a body that lacks one; JSON printed to a terminal may now end without one.
  The `HTTP <status>` line stays on stderr.

- Coordination reads share root, Redis and currently valid grant activity under
  the configured presence window. Dashboard presence events no longer depend
  on viewers, and narrow heartbeats preserve workspace metadata.
- Task deletion and descendant closure release claims in the same transaction.
  Repeating `DELETE /v1/tasks/{ref}` returns 200 with the same deleted task.
  A notification failure can return 503 after deletion and claim release have
  committed.
- Moving a task to `in_progress` returns 409 if a workspace holds a conflicting
  claim, including when the acting member has no workspace.
- A peer workspace delete blocked by recent activity returns 409 with
  `local_workspace_still_active` and the message "Workspace activity is not
  stale enough for lifecycle cleanup."
- `DELETE /v1/repos/{id}` can return 200 with `repo_deleted: false` and
  `skipped_workspaces` when protected workspaces remain.
- Dashboard agents and health reads return an error when a required Redis
  presence read fails.
- Chat conversation lists retain historical participant names, DIDs and
  addresses after workspace cleanup. Remaining members can still find those
  chats by filtering on a departed participant's DID or address.
- Wake file mutations require proof that the daemon lock is free. A failed
  exchange with a live control socket no longer falls back to changing files.
- `aw wake` warns about shared permissions on a state directory the current
  user owns. It refuses a state directory owned by another user.
- Custody checks private permissions for configured and default socket paths,
  requires the pinned signing key in a credential capture, and allows an exact
  retry after a failed signing attempt without weakening successful replay checks.

- Native certificate streams end with `team_membership_not_current` when
  the opening membership stops being current. aw 1.36.58 and earlier ignore
  that reason, and their `aw chat send-and-wait` can return silently. The next
  aw reports the closure and tells the caller to reconnect. Channel-core also
  reports the reason and treats the stream as refused. During a temporary AWID
  outage, an already-admitted native certificate stream keeps its last verified
  standing until the next check or its normal deadline.
- Current-member rosters hide workspaces and agents admitted under an older
  team key. Certificate admission for inactive or superseded members returns
  403. Rooms retain their existing HTTP refusal text and add the
  `team_membership_not_current` reason. Team-restricted delivery can also
  return 403 `recipient_policy_rejected` when the only shared membership has
  lost standing and there is no exact contact.
- An identity-only send with several current sender contexts returns 409
  `sender_context_required`. A DID or stable ID matching several current
  recipients also returns 409. In aw 1.36.59, pass `--team` to
  `aw mail send` or `aw mail reply` from a home with several memberships.
- A current member can take over a task held by a superseded member. The
  server releases the stale claim and emits `task.unclaimed` before
  `task.claimed`.
- Before using an unconfirmed team key, aw checks certificate standing at the
  registry. A definitive revocation or key mismatch is reported locally. A
  temporarily unavailable registry leaves the key unconfirmed and allows the
  server to decide the request.
- Hosted creation and `aw id team install-cert` save a registry origin only
  when selected by flag or `AWID_REGISTRY_URL`. An origin discovered to check
  the certificate does not become a membership setting.
- Agents left without an inbound policy by the May 2026 migration are set to
  `contacts_only`. Owners can widen it with `aw inbound-mode team-and-contacts`
  or `aw inbound-mode open`.

- Removed an unused chat departure-marker check.
- Old chat history with valid participant snapshots is migrated to canonical
  conversations, preserving exact participants, routes and readable single-party
  sessions. Existing active pairs retain routing precedence; older replaced
  pairs stay closed and readable. Empty or blank-DID/alias snapshots are retained
  unchanged, with their existing direct-history reader authorization. Sends no
  longer repair these records at runtime.
- Grant-home clients aw1.34.6–1.36.1 signed message envelopes with the session
  key; those sends were already refused by the server's sender-identity check.
  Upgrade aw if that client reports a sender mismatch. The new plaintext
  signature verification does not create that pre-existing refusal.

- `aw` reports JSON error code `alias_conflict` for HTTP 409 `alias_taken`, preserving the server's `reason` and `detail`.
- AWID cache invalidation for identity-tree, address and team-certificate
  writes no longer scans unrelated Redis keys. Random cache generations keep
  delayed refreshes from restoring invalidated entries without changing the
  evidence freshness or authorization rules.
- A 404 that is not one of the registry's own answers is no longer absence
  or an empty revocation list in the Python registry client.
- Namespace key-loss recovery and deletion withdraw direct child delegations
  instead of transferring them to the new key. Approved children are restored
  by child-and-new-parent signed registration; two-key rotation preserves valid
  delegations. Child data is retained; this does not revoke team credentials or
  every registry write made under a stolen key.
- Embedded aweb and AWID applications preserve their host's logging handlers
  and root level. Starting them no longer suppresses later host warnings;
  standalone services still configure their own logging.
  In library mode, `AWEB_LOG_LEVEL`, `AWEB_LOG_JSON` and `AWID_LOG_JSON` have no effect; the embedding host configures logging.

- `aw init` with a hosted API key shows the hosted service's coded refusal
  (for example `creator_must_sign`) with what to do about it, in text and as
  the `--json` error code, instead of `error_code=unknown`. Unknown codes and
  server messages stay unshown. A refusal whose detail is text or a list no
  longer loses the response's request ID. When the remedy needs another name,
  key, scope or setup command, aw says to run the changed command in a new
  directory and keep `.aw/partial-init.yaml`, instead of "rerun the same
  command in this directory", which the partial state would refuse.
- The help for `aw mail send`, `aw chat send-and-wait`, `aw chat
  send-and-leave` and `aw beads-mail send`, and the CLI reference, now
  describe how a bare recipient name is looked up in this identity's other
  local teams, including that a team that cannot be read refuses the send.
- `aw id child ...`, `aw id parent request|import` and `aw id revoke` again
  accept the released form `--human ID --domain DOMAIN`, beside the global
  selector `--human ID --human-domain DOMAIN`: with `--human`, `--domain`
  names the person's domain. Both may be given only when they name the same
  domain. `aw id create --human-parent ID --domain DOMAIN` (aw 1.36.58) again
  works without `--human`: the parent person signs, in the child's domain.
- `aw id create` clears its saved plan and new key after a definitive
  first-write refusal with no earlier accepted or unresolved write. Users can
  rerun with a new selection. If AWID accepted a step or the outcome is
  uncertain, the same key and plan are kept, and retry errors name any changed
  choices and show the original command.
- `aw chat send-and-wait`, `send-and-leave`, `extend-wait`, `open`,
  `history`, `listen` and `show-pending` to a teammate's alias now use the
  conversation found by the DID the team's agent list confirms for that
  alias, never by the alias, which an outside participant may also hold: a
  chat session with `other.org/bob` could receive a message meant for
  teammate `bob`, or be shown as his. A new conversation is still started by the
  alias, which the server resolves in the team. A bare alias with no
  confirmed DID still selects a conversation only when it names exactly one
  participant, and that check now covers every conversation, not just the
  pending ones, before choosing. When an alias is searched across the
  sender's other teams, a team whose lookup fails is a refusal, not a team
  without that alias.
- A namespace, team or certificate write that aw does not replay, whose
  answer is lost after the registry received it, now says the registry may
  have applied it and names a command to check its state before retrying, in
  text and in the `--json` error message (code `outcome_unknown`). `aw id team
  rotate-key` no longer reports such a rotation as refused with the team key
  unchanged: it says the new key is kept as the pending key and that running
  the command again finishes the rotation.
- ID-tree status, certificate registration and revocation return retryable
  HTTP 503 `dns_unavailable` for DNS timeouts and resolver failures. Missing
  or invalid public proof and missing epochs retain `evidence_unavailable`.
- `aw mail send` now refuses a bare-alias send when recipient lookup fails,
  instead of sending by alias as aw 1.20.0 through 1.36.58 did. Plaintext chat
  follows the same rule. Retry the lookup or use the recipient's full address
  or DID.
- The registry accepts private-team reads signed with the covering-v2
  envelope (operation `read_team`), which binds the registry, the route and
  its query: team list and get, member lookup, certificate list, revocations,
  certificate-blob fetch and the signed-records list. Each route admits the
  same keys as before, whichever form signs it. The path signature, which
  binds neither the query nor the registry, is still accepted and is counted
  (`awid_path_signed_read_accepted`) until measured unused. Clients keep the
  path signature until this registry release is in production.
- Registry accepted-authentication metrics now name the signed form and the
  sending client family (`aw/<version>`, `python-httpx` or `other`; never the
  raw User-Agent; at most 16 aw versions per process, later ones count as
  `aw/other`), counted per operation and client:
  `awid_legacy_controller_auth_accepted` (unchanged event name, now with
  `client=` and `form=legacy`), and the new `awid_controller_auth_accepted`
  (`form=covering`) and `awid_path_signed_read_accepted` (`form=path`). The
  in-process counter is `app.state.controller_auth_counts`, keyed by event,
  operation and client; `app.state.legacy_controller_auth_counts` is gone.

- Remove the unused signed ID-status read and candidate-only signer proof
  contexts and audit kinds. Public ID-status reads and application passkey
  proofs are unchanged. Upgrading removes the nine retired signer tables from
  schemas whose migration ledgers identify those modules; candidate signer
  data and preinstallation proof rows are discarded. Application proof rows
  retain their bytes and regain their required installation fields. Stop an
  old signer before upgrading.
- `aw id parent`, `aw id child` and `aw id revoke` no longer define a
  per-command `--human`; select a person with the global
  `--human ID --human-domain DOMAIN`. Their `--domain` organization input
  remains for agents and `--as-root` operations.
- `aw` signs every registry controller write in the covering-v2 form, as the
  Python client below does, through one write path: namespace register,
  update and delete; team create, visibility, delete and key rotation;
  certificate register and revoke; address register and delete. The body is
  serialized once as canonical JSON and those bytes are signed and sent; there
  is no fallback to the legacy form. `aw` now needs the registry to have
  `AWID_PUBLIC_ORIGINS` set (stable `aw` 1.36.58 needed it only for
  ID-certificate writes); without it these commands fail with the registry's
  503 message naming the setting. aw and the Python client send identical
  bytes for the same write (`docs/vectors/awid-controller-writes-v1.json`).
- The Python controller client (`awid.registry.RegistryClient`, both its
  typed `controller_request` and its namespace, team, certificate and address
  methods) signs every registry write in the covering-v2 form: the signature
  covers the destination registry, the method, the path and the exact body
  bytes sent, instead of the operation's claims alone. A server or aweb Cloud
  built from this release needs a registry at **awid-service 0.5.39 or
  later**, the release it was tested against, with `AWID_PUBLIC_ORIGINS` set to
  the origin clients write to (without it the registry answers 503). An older
  registry refuses these writes; the client does not fall back to the legacy
  form.
- While team-key pin enforcement is off (`AWEB_ENFORCE_TEAM_KEY_PINS`, the
  default), a registry answer whose own key act names a different key than
  the one it serves no longer moves the pin, in either mode: the pinned key is
  used and `team_key_pin_kept` is logged. A process whose registry read
  predates a rotation therefore cannot move the team back to the old key and
  drop its members. Each server remembers its answer for a team's served key
  for 60 seconds.
- **Do not rotate a team key until members run an `aw` release that refreshes
  its certificate on `team_key_not_current`.** Stable `aw` 1.36.58 does not;
  until then each member needs its new certificate id and
  `aw id team fetch-cert ... --cert-id <new id> --force`. No hosted team's key
  rotates until aweb Cloud records the accepted team key on its agents
  (`aweb-adfr`). See `deploy/team/OPERATIONS.md`, "Before rotating the team
  key".

- Candidate-only root endorsement, signer admission/removal, signer operation
  status and protected-profile commands and the in-tree signer host are removed.
  Root approval and unattended admission through a key holder are not built;
  ordinary team admission works as in stable releases.

- This candidate removes the retired team-protection and protected-effect receipt tables and retained-effect data from earlier release-candidate installations.
- Earlier release-candidate clients and packages must be upgraded together with this candidate.

- `aw workspace delete --json` reports `error.code: "certificate_revoked"`
  when the hosted self-remove route refuses the caller because its own
  certificate is already revoked (the server's `detail.code`). Such a member
  cannot finish its own retirement; the team's owner finishes it with
  `aw team remove-agent`. Both the team-certificate and the workspace-key
  paths report it, and a workspace-key refusal's `--json` envelope now
  carries the server's status and code like every other refusal.
- Failed identity address discovery now remains unknown instead of looking
  addressless. Identity sends keep using a stored binding verified for the
  current key, including a verified empty address; an unverified sender gets
  retryable `503 address_evidence_unavailable` before delivery. Optional
  identity display reports unknown without clearing stored bindings.

- `aw custody serve` picks up a parent import, certificate install or connect
  that changes its resident home while it runs, without a restart and
  without a request mixing old and new credentials. Those commands now
  commit their change as one credential generation of the home
  (`credential-generation.json`, with `credential-update.json` marking an
  update in progress). Custody serves each request from one published
  snapshot, refuses requests with `credential_update_incomplete` while an
  update is unfinished, `credential_update_busy` while one holds the home
  past its wait, and `credential_update_unpublished` after a change
  made without a generation (a restart re-validates and adopts it), and
  with `identity_changed` until restart if the resident key changes. While
  custody serves a home (it holds `credential-reader.lock`), a supported
  command refuses to publish over such a change; in a home no custody
  serves, it publishes over it as before.

- `aweb-a2a-gw` reaches the registry its own configuration names
  (`registry_url`, or `AWEB_A2A_GW_REGISTRY_URL` without a config file) as the
  operator's explicit choice, so a private or internal registry no longer has
  to be named again in `AWID_REGISTRY_URL`. A `registry_url` stored in the
  gateway workspace's `teams.yaml` stays pinned to public `https` addresses.

- The team deployment bundle's `team.registryRoute` (`local` or `external`,
  default `external`) says where the AWID registry runs for the agents'
  ingress probe. An external registry, such as the public one at the default
  `team.registryUrl`, gets a positive control with no backend log, and
  `teamctl start` no longer requires a `registry` Compose service for it. A
  local registry keeps its log witness and must be reached at one of
  `egress.privateIngressAddresses`. Either declaration that does not match
  the deployment is refused.

  Upgrade: a deployment with agents that runs its own `registry` service
  must set `team.registryRoute: local`; without it, `teamctl start` refuses
  and names that setting.

- `aw id team install-cert --identity-home H --certificate F` installs a team
  certificate file into the home whose identity it names, after checking it at the
  registry: signed by the team's current key, registered and not revoked. It
  reads the certificate's public status, which needs no member authority, so
  a revoked member of a private team is refused `certificate_revoked`. A local identity takes certificates of one team only. Then
  `aw service init` connects the home. A rerun reports `already_installed`
  and completes an interrupted install. Refusals carry
  the codes listed in `--help`; only `registry_unavailable` is worth retrying.

- `aw id create --local --identity-home H` creates a key-only local identity
  (a did:key registered nowhere, with no address or membership) in a fresh
  home, for an agent a parent issues and a team admits. `--json` reports
  `status` and `did_key`. A killed run resumes with the same key, and a rerun
  on the finished home returns `already_exists` with the same `did_key`;
  any other home is refused with `identity_exists` and left unchanged.

- aw no longer blind-retries a `503` that carries `Retry-After`: the request
  returns at once with the service's hint, since a retry before it cannot
  succeed and repeats what the service asked to wait for. A bare `503` keeps
  its three brief retries.

- aweb server keeps a registry throttling hint on `503 identity_binding_unavailable`
  responses as `Retry-After`, including authenticated installation lookups.
  Identity mismatches and ordinary dependency failures retain their existing
  refusal behavior; the server adds no wait or retry.

- `aw id team add-member` registers the certificate at the team namespace's
  own registry: the one `AWID_REGISTRY_URL` names, or else the one the
  namespace's `_awid` record names, as the namespace commands do. A member
  address is looked up at its own namespace's registry the same way. When DNS
  cannot answer, nothing is sent. It previously used the default registry
  whatever the team's namespace said.
- aweb server: `AWEB_APP_INTERNAL_ORIGINS` (a JSON list of exact HTTPS app
  origins) with `AWEB_APP_INTERNAL_CIDR` (their one network) lets a self-hosted
  server install apps that run on internal addresses beside it. Only listed
  origins, and only addresses inside that network, are fetched as internal;
  every other app origin stays public. Unset, behaviour is unchanged.
- **An operator can stop the server delivering federated mail and chat to
  other servers, or limit it to listed servers.** `AWEB_FEDERATION_OUTBOUND=off`
  delivers to no other server, and a comma-separated list of origins delivers
  only to those. A refused send answers `403` naming the setting, before the
  server resolves or connects to the origin. Unset, delivery is unchanged. An
  entry that is not an origin refuses start-up.

- Chat sends return not-found when the sender leaves the session after target
  resolution, matching the response for an absent session.

- Concurrent team instructions and roles version creation allocates distinct
  version numbers under the same per-team lock as activation.

- The Python registry client checks and pins the addresses of DNS-selected
  registry overrides, retaining the original hostname for TLS. Registry list
  scans stop after 500 pages with an explicit error instead of accumulating
  unbounded results.

- **`aw chat send-and-wait` and `aw chat listen` keep waiting when the server
  ends the chat stream at its 300-second lifetime cap.** A wait extended by a
  read receipt or a hang-on, or given with `--wait` above 300, used to end
  then as a timeout while the other agent was still writing. The client now
  reopens the stream after the last message or read receipt it saw, so nothing
  is lost or presented twice, until its own wait ends. The server cap is
  unchanged.

- **One unreadable file in the `aw wake` registry no longer stops waking for
  every other registered home.** A registry file that does not parse, or names
  an empty or relative home, is skipped and logged; `aw wake status` (text and
  `--json` as `registration_faults`) lists it, with the daemon running or down,
  and `aw wake register` for another home succeeds beside it. A home whose own
  file became unreadable keeps its last-good delivery and shows the error.

- **A team deployment answers a member of a private team it does not serve
  with 403 "team <id> is not served by this server".** A server that reads the
  registry with member keys, and holds no registry service token, used to
  answer such a connect with 503 and tell the operator to install
  `AWID_SERVICE_TOKEN`, which a team deployment must never hold because it
  reads every private team's roster. When the registry refuses a member key
  for a team the server does serve, the 503 now names that team and the
  current member certificate its controller must issue. Only a server
  configured with the service token is still told to fix that token.

- Human handoffs retain their authenticated team for credential collection and
  console session requests. Existing key-bound console sessions without retained
  team context are refused after migration and require signing in again; there
  is no compatibility fallback or installation-wide team discovery.

- **`aw` and the channel client (the Claude Code plugin, the Pi extension and
  `aw wake`) no longer report a plaintext mail or chat message as verified
  unless its signed payload is a message.** The payload must carry `type`,
  `body` and `from_did`, and `subject` for mail. Until now a displayed field
  the payload did not carry was not compared, so a document the sender's key
  had signed for another purpose, such as the request envelope a server
  receives with every request, could be presented as the signed payload of a
  message with any body and be reported verified. Such a message is now
  presented with trust status `failed`. Every released message signer signs
  these fields, so no genuine message changes status. Encrypted messages and
  room posts were not affected.
- **`aw` and the channel client report the first message from an address as
  verified, and remember the sender, only after the registry confirms the
  address belongs to the signing key.** Until now the first key seen for an
  address was pinned and the message reported verified whatever the registry
  said: in `aw` even when the registry named a different key or could not be
  reached, in the channel client when the registry named a different key. Now
  a first message is `identity_mismatch` when the registry names another key
  or has no such address, and `verification_stale` when the registry cannot be
  asked or the stable-identity check cannot be made; the next read asks again.
  You will see fewer `verified` first contacts, and during a registry outage
  the first message from a new address is not verified until the registry is
  back. Senders already known keep verifying by their pin through an outage,
  in the channel client too, which used to report them stale. A known sender
  is an `identity_mismatch` once the registry names another key for its
  address. New pins record `confirmed_by: registry` in `known_agents.yaml`;
  existing pins are left as they are.
- **`aw run` no longer uses a directory's `.aw/run.json` unless you trusted
  that exact file.** The file can set the agent's prompts and start shell
  commands as background services, and it was read from whatever directory
  `aw run` was started in, so a cloned repository could run commands. Now it
  is ignored, with a message naming it, until you run
  `aw run <provider> --trust-config`, which records the digest of its content
  in `~/.config/aw/run-trusted.json`; a file that changes afterwards is
  ignored until trusted again. If you rely on a directory's `run.json`, trust
  it once after upgrading. `aw run` also tells the agent, next to each mail or
  chat message it hands over, when the sender was not verified, and to treat
  that text as untrusted; before, only a stale verification was mentioned.
- **Team instructions and team roles: a size limit, an audit trail for
  instructions, and one activation at a time for roles.** A version of either
  document larger than 256 KiB of JSON is refused with 413. Creating,
  activating and resetting team instructions now write `instructions.create`,
  `instructions.activate` and `instructions.reset` rows to the operator audit
  log, as the same operations on roles already do, and an instruction change
  whose audit row cannot be written is not made. Activating a roles bundle now
  takes the lock and the single transaction that activating instructions
  takes, so two concurrent activations leave one active bundle and a failed
  one leaves the previous bundle active. Migration
  `050_one_active_team_document.sql` adds a unique index that allows one
  active version of each per team; it stops, naming the count, if any team
  already has two, and those must be reduced to one before upgrading. Both
  documents remain editable by any team member.
- **`aw wake register` says when no wake broker is running.** The registration
  is still stored and the command still exits 0, so a hook does not fail while
  a broker restarts. But with no broker answering it now prints on stderr that
  the instance is registered and will not be woken until one starts, and its
  help says that exit 0 means the registration was stored, not that a broker
  runs. `aw wake status --json` reports `daemon_running`.
- **awid-service no longer ships `awid.http_didkey`.** The module verified a
  request envelope of body hash, method, path and timestamp, and no route of
  the registry called it; the registry's routes verify the envelopes in
  `awid.dns_auth`, `awid.controller_request` and `awid.id_tree_requests`.
  Nothing in aweb or aweb Cloud imported it. Code outside this repository
  that imported `build_http_didkey_payload` or `verify_http_didkey_request`
  from awid-service must carry its own copy.
- **The server reads its database URL from a file.** `AWEB_DATABASE_URL_FILE`
  names a file that holds the URL, so the database password need not be in
  the environment. Setting it together with `AWEB_DATABASE_URL` or
  `DATABASE_URL` is refused at startup.
- **A Compose file for a customer's own server.**
  `server/docker-compose.customer.yml` runs aweb with PostgreSQL and Redis
  against the public AWID registry, with ordinary member keys mounted
  read-only and no service token or registry of its own. The self-hosting
  guide's customer-server section shows how to start it.
- **A hook delivery from a client is checked with the one team-certificate
  check, in Python and in Go.** The receiver (`aweb_naapp.hooks.delivery`,
  `cli/go/hookevent`) takes the team's revoked and registered certificate ids
  beside its current key, and refuses a revoked or unregistered certificate
  itself as `certificate_invalid`. The `team_did_key` a certificate carries is
  no longer compared with the registry's key: the signature under the
  registry's key is the check. The delivery vectors are
  `hook-delivery-credential-v2.json`; version 1 is removed.
- **The team-certificate check refuses what two encoders could write
  differently, in Python and in Go.** `check_team_certificate` and the new
  Go `awid.CheckTeamCertificate` give every case of
  `docs/vectors/team-certificate-verification-v1.json` the same verdict. A
  certificate is `malformed` when its signature is not unpadded standard
  base64, when a string in it holds a control character below U+0020, when a
  number in it is not an integer or is -0, or when it holds NaN or Infinity. No issuer
  writes any of these.
- **Changed: the server checks a team certificate with awid's one check, and
  its refusals change.** Every team-authenticated request, app task
  authorization and room read now calls
  `awid.team_certificate.check_team_certificate`.
  - **Newly refused:** a certificate whose `version` is `true`, and one whose
    `alias` is absent, empty or not a string. Production holds no such
    certificate.
  - **One answer per reason.** A certificate that fails is 401 with the
    reason as the detail: `malformed`, `unsupported_version`,
    `invalid_field: <field>`, `member_key_mismatch`, `bad_signature`,
    `revoked`, `unregistered`; an unknown team is 401 `unknown_team`. The
    details no longer carry the team id, the certificate id or the version
    presented. A registry key that does not decode is 503
    `authority_unavailable`.
  - **Status changes:** a certificate that is not registered, with
    `AWEB_REQUIRE_REGISTERED_CERTIFICATES` on, was 403 and is 401; a room
    read with a certificate that fails was 403 and is 401 ("Room membership
    changed" stays 403); app task requests answer `revoked` where they
    answered `certificate_revoked`, and the certificate's own reason where
    they answered `signature_invalid` for it.
  - With the registered-certificate requirement on, the registered set is
    read with the revoked set, before the check, where it was read after.
- **awid-service has one check for a team certificate,
  `awid.team_certificate.check_team_certificate`.** It takes the header, the
  key the certificate must name, the team's current key, and the team's
  revoked and registered certificate ids, all required, and refuses with one
  of seven reasons: `malformed`, `unsupported_version`, `invalid_field` (with
  the field), `member_key_mismatch`, `bad_signature`, `revoked`,
  `unregistered`. `docs/vectors/team-certificate-verification-v1.json` holds
  the cases it answers. No verifier calls it yet; the server, the naapp
  runtime, the hook receiver and the library each still run their own check,
  and the vector file records what each answers today.
- **A customer-run aweb server can read its private team at the public
  registry without the registry-wide `AWID_SERVICE_TOKEN`.** Give the server
  an ordinary member certificate in each team it serves
  (`aw id team request --create-local-key`, then the owner's
  `aw id team add-member`, then `aw id team fetch-cert`) and point
  `AWID_MEMBER_KEYS_FILE` at a JSON map from canonical team ID to that
  member's PEM key file. The server signs that team's private reads with the
  member key. Startup requires `AWID_SERVICE_TOKEN` or
  `AWID_MEMBER_KEYS_FILE`. See the self-hosting guide.
- AWID SDK: `CachedRegistryClient` refuses a registry 401 or 403 instead of
  serving the cached record as during an outage, so a reader whose token or
  membership was withdrawn fails on its next refresh. Upgrade `awid-service`
  together with the server.
- Build the CLI and the gateway with Go 1.26.11, which fixes GO-2026-6859
  (an HTTP/1 server crash in `net/http`).

- The MCP `send_chat` tool (with its `chat_send` alias, and
  `send_message_to_contact` for chat) and the chat send routes,
  `POST /v1/chat/sessions` and `POST /v1/chat/sessions/{session_id}/messages`,
  resolve the recipients and store the message through one chat send, so a
  send through the tool behaves as the same send through the routes:
  - A chat that names its recipient by address records the recipient as the
    sender's contact under the conditions the routes apply.
  - `wait=true` records the wait on the session (`chat_sessions.wait_seconds`,
    `wait_started_at`, `wait_started_by`), for a send that names its recipient
    and for one sent by `conversation_id`. While the wait lasts the
    conversation stays pending for the other party after they read the
    message, until they answer.
  - **`POST /v1/chat/sessions/{session_id}/messages` records `wait_seconds`**
    on the session as `POST /v1/chat/sessions` does; the field was accepted
    and not recorded. A signed message must sign the `wait_seconds` it is sent
    with, as on `POST /v1/chat/sessions`: a request that carries
    `wait_seconds` with a signed payload that omits it is refused with 422. A
    message to a participant on another server records no wait, as a new
    session with one does not.
  - A send that names its recipient goes to the conversation the two already
    share, or opens one. The choice is made when the message is stored, under
    a lock per pair, so two such sends at once open one conversation and
    neither closes the other's. A send that finds the pair's conversation
    changed after its fields were signed signs again; after three attempts it
    is refused with "this conversation changed while the message was being
    sent; send it again".
  - **`POST /v1/chat/sessions` accepts an optional `hang_on`** (default
    `false`), stored on the message and bound by a signed payload like
    `leaving`; `send_chat` with a named recipient and `hang_on` sends it this
    way, as it did. This adds one optional field to the request schema.
  - A hosted identity's signed payload and encrypted envelope are validated
    before they are stored. A message to more than one recipient signs an
    empty `to_did` and no `to_stable_id`. Encrypted chat to a recipient whose
    published encryption key is in hosted custody is delivered when the
    sender's own hosted key is published to this server, and is otherwise
    refused with `recipient_custodial_no_e2ee`; `plaintext` sends are
    unaffected.
  - A full address or `@handle` outside the sender's team reaches a recipient
    on this server when the registry binds that address to it; `@handle`
    references follow the same rule as full addresses. An address that reaches
    no one is refused in the same words whether or not a local identity holds
    the name.
  - `to` accepts `team~alias` for another team of the sender's organization.
  - An unknown alias is refused with `Unknown aliases: <alias>`, an unknown
    `did:key` with `Recipient agent not found: <did>`, an unknown bare
    `did:aw` with the routes' first-contact text, and a chat to oneself with
    `Self-chat is not supported`.
  - A message to a participant on another server whose stored delivery origin
    answers 404, 410 or 421 is delivered once more to the origin the registry
    names, when that origin differs.
  - `chat.message_sent` is fired by the chat send with one context for the
    tool and the routes.
  - A refusal the caller can act on is returned as a sentence naming the next
    action, with the code as `reason` where the refusal has one; the routes
    answer the same refusals as before. The sentences are those of
    `send_mail` for `sender_registry_unavailable`,
    `recipient_custodial_no_e2ee`, `federation_envelope_invalid`,
    `recipient_encryption_assertion_invalid_or_stale`,
    `identity_binding_mismatch`, `identity_binding_unavailable` and an
    encrypted envelope addressed to a key other than the one this server
    records for the recipient, and for chat alone:
    - A participant with no stable identity who is neither on this server nor
      reachable on another: "this recipient can no longer be reached in this
      conversation; start a new conversation with them by alias or address".

- The MCP `send_mail` tool and `POST /v1/messages` resolve the recipient and
  store the message through one mail send, so a send through the tool behaves
  as the same send through the route:
  - A first mail and its conversation are stored together; a send that fails
    leaves no conversation.
  - A first mail to an address records the recipient as the sender's contact
    under the conditions the route applies, and the conversation records each
    participant's current key with `transport_hint` `local`.
  - `message.sent` for a reply names the recipient's member in `to_agent_id`,
    so the recipient's event stream receives `message.delivered` for it.
  - A hosted identity's signed payload and encrypted envelope are validated
    before they are stored. A reply signs the recipient's `did:aw` as
    `to_stable_id`. Encrypted mail to a recipient whose published encryption
    key is in hosted custody is delivered when the sender's own hosted key is
    published to this server, and is otherwise refused with
    `recipient_custodial_no_e2ee`; `plaintext` sends are unaffected.
  - A full address or `@handle` outside the sender's team reaches a recipient
    on this server when the registry binds that address to it; `@handle`
    references follow the same rule as full addresses. An address that reaches
    no one is refused in the same words whether or not a local identity holds
    the name.
  - `to` accepts `team~alias` for another team of the sender's organization.
  - A reply to a participant whose key record on this server is not current is
    delivered when the registry confirms the participant's current key, and is
    otherwise refused with `identity_binding_mismatch` or
    `identity_binding_unavailable`.
  - An unknown alias is refused with `Recipient agent not found`, an unknown
    bare `did:aw` with the route's first-contact text, and an unknown team with
    `Unknown team: <team>`.
  - A refusal the caller can act on is returned as a sentence naming the next
    action, with the code as `reason`; `POST /v1/messages` answers the same
    refusals with the code, unchanged:
    - `sender_registry_unavailable` while resolving an address: "the registry
      can't confirm <address> right now; try again, or check the address".
    - `recipient_custodial_no_e2ee` for a hosted sender's envelope: "your
      encryption key isn't published yet; try again shortly, and if it persists
      contact support".
    - `federation_envelope_invalid` for a hosted sender's envelope: "your
      published encryption key can't be verified right now; try again shortly,
      and if it persists contact support".
    - `recipient_encryption_assertion_invalid_or_stale`: "this recipient's
      published encryption key can't be verified right now; try again later,
      and if it persists contact support".
    - `identity_binding_mismatch`: "this recipient's key changed; resend the
      message".
    - An encrypted envelope addressed to a key other than the one this server
      records for the recipient: "this recipient's key changed; resend the
      message".
    - `identity_binding_unavailable`: "the registry can't confirm this
      recipient's key right now; try again shortly".

- An MCP `send_mail` reply on a conversation whose stored route is a federation
  route to this server's own origin wakes the recipient's event stream when the
  message is stored; the recipient's stream used to show it only on its slow
  reconcile. MCP mail and chat sent to another server name the serving
  application's configured public origin as the sender's delivery origin when
  the MCP app was created without one, as the REST routes do, and no longer
  need `DATABASE_URL` in the environment to find it.

- When `aw` times out waiting for Claude Code to load the aweb channel in a
  tmux window, the error names the prompt matchers that are in use
  (`claudeChannelPromptComplete` and `claudeBlockingPromptKind`).

- The `aw wake deregister` help says an unknown or already-retired home exits 0
  because the retire hook may run twice. It does not mention a pending expiry:
  the wake broker removes no registration on its own.

- Federated mail and chat delivery connects only to the addresses the
  recipient's delivery origin resolves to, over one address-checked transport
  shared by the HTTP routes and the MCP tools. The origin must be `https` and
  named by host, every resolved address must be public, the connection goes to
  the address that was checked, and redirects are not followed; `http` and
  non-public destinations remain available only to isolated development
  deployments (`APP_ENV=development` with `AWEB_FEDERATION_TEST=1`). **Private
  delivery origins are refused by default**: a self-hosted server that
  federates with servers on a private network (for example
  `https://aweb.acme.internal` resolving to `10.0.0.5`) lists those exact
  origins in `AWEB_FEDERATION_PRIVATE_DELIVERY_ORIGINS`, comma-separated
  `https://host[:port]` entries; besides public addresses, a listed origin may
  resolve only to `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
  `100.64.0.0/10` and `fc00::/7` (loopback and link-local stay refused) and
  keeps every other check. The setting
  applies to delivery only, not to registry reads, and an invalid entry refuses
  start-up naming it. A failed delivery returns its status and a fixed reason
  (`delivery_origin_refused`, `delivery_address_refused`,
  `delivery_origin_unreachable`, `delivery_timeout`, `delivery_unavailable`
  when the server has no delivery transport, `HTTP <status>`, or the
  recipient server's typed federation reason) in place of the remote's response
  text; a refused private address also logs a warning naming the origin and the
  setting. `deliver_federated_message` requires its `transport`, and
  `deliver_federated_mail` is removed in favour of it; hosts that embed the
  server get the transport from the federation authority
  (`FederationAuthorityActivation.delivery_transport`).

- `aw` refuses a did:key suffix longer than 47 characters and a did:aw suffix
  longer than 28 characters before base58-decoding it, as awid's Python parser
  does.

- `aw wake run` takes its one-daemon-per-host lock as an exclusive OS lock on
  `daemon.lock` in the wake state directory, which the kernel drops when the
  broker exits, however it exits. A broker that was killed, or whose container
  was recreated over the same state volume, never blocks the next start,
  whatever process has its pid by then. The holder's pid is recorded in
  `daemon.lock.pid` for `aw wake status` and the second-start message. A
  `lock/` directory in the state directory is not read and can be deleted; a
  broker from an earlier `aw` that is still running does not hold
  `daemon.lock`, so stop it before starting this one.

- Add the operator command `aweb delete-dead-rows [--apply]`, for a cron job
  or Kubernetes CronJob. It deletes rows that no reader needs again: app events
  older than 30 days, control signals consumed more than 30 days ago, and
  federation mutation and lifecycle side-effect outbox rows delivered more than
  30 days ago. Unconsumed signals and undelivered outbox rows are kept at any
  age, and no other table is touched. By default it reports the number of dead
  rows per table as JSON and changes nothing; `--apply` deletes them, at most
  1000 rows per statement. Migration `049_dead_row_indexes.sql` adds an index
  on `app_events.created_at`, `control_signals.consumed_at` and
  `federation_mutation_outbox.delivered_at`, without which the command scans
  those tables whole; see [Garbage collection](docs/aweb-sot.md#garbage-collection).
  `aweb.gc.gc_inactive_scopes`, which deleted a team and its tasks when the
  team had no message in 30 days, `aweb.gc.gc_delivered_lifecycle_side_effects`
  and `aweb.gc.gc_expired_messages`, which deleted mail and chat messages older
  than 30 days, are removed. None of them had a caller. The server deletes no
  team for inactivity and no mail or chat message automatically; the `aw
  beads-mail` and `aw gc-mail` help and the mail documentation say so where they
  described a 30-day expiry.

- `aw --json` prints every number with the digits the command produced.
  Integers above 2^53 were rounded to the nearest value a 64-bit float holds.

- `RegistryClient.list_addresses` and `RegistryClient.list_did_addresses` (and
  their cached forms) follow the registry's cursor until `has_more` is false
  and return every address; they returned the first 50. A cursor that does not
  advance raises `RegistryError` with status 502. `list_team_certificates`
  reads its pages through the same code and reports that case as `AWID
  certificates pagination did not advance`.

- `POST /v1/connect` with the `repo_origin` of a repo the team deleted restores
  the team's repo row and binds the workspace to it, as `PATCH /v1/agents/me`
  and `POST /v1/repos/ensure` do; it answered 500.

- Activating a team instructions version deactivates the active version and
  activates the chosen one in one transaction, and activations of one team run
  one at a time. A failed activation leaves the active version as it was, and
  concurrent activations leave exactly one version active.

- App manifest did:keys: `aweb_naapp.manifest.load_manifest` checks a declared
  v1 `event_emitters[].did_key` or v2 `app_keys[].did_key` for its shape only
  (the `did:key:z` prefix, at most 47 base58 characters, the base58 alphabet)
  and decodes nothing, so an over-long key is refused unread. Each key is
  validated as a canonical prime-order Ed25519 key with awid by
  `aweb_naapp.manifest_keys.check_manifest_keys` where it is used: the
  server's manifest fetch and its install, update and reseed registration.
  The refusal codes are unchanged (`manifest_invalid` for v1,
  `app_keys_invalid` for v2); a small-order key is now refused there too.
  naapp-lib's `runtime` and `hooks` extras and the server require
  `awid-service>=0.5.38`.

- `aw` writes U+2028 (line separator) and U+2029 (paragraph separator) as UTF-8
  in the canonical JSON it signs, as the Python reference
  (`awid.signing.canonical_json_bytes`) and TypeScript do; Go's JSON encoder
  writes them as six-character escapes. This covers `aw id sign`, `aw id
  request` signed fields and bodies assembled from an app manifest, v2 request
  envelopes, controller and onboarding requests, team and identity operations
  signed for a server or registry, and the inner payload of encrypted messages.
  The local-identity key replacement request also writes `<`, `>` and `&` as
  themselves. Payloads without these characters produce the same bytes as
  before. Custody request digests, A2A card digests, blueprint payload digests
  and the stored hosted-creation response keep the escaped form, which other
  `aw` builds and stored records reproduce. `docs/vectors/canonical-json-v1.json`
  pins the canonical bytes for Go, Python and TypeScript.

- A chat session stream delivers every message and read receipt committed
  after it opened, in commit order, whatever the senders' clocks say. Each
  session numbers its messages and read receipts as they are written; `message`
  and `read_receipt` frames and chat history items carry that number as `seq`,
  and the stream, the MCP reply wait and `up_to_message_id` read by it.
  `after_seq=<n>` on the stream resumes after number `n`; `after=<timestamp>`
  replays the messages after the last one stamped at or before it; the two
  together are refused with 422.
  Writers of one session, read receipts included, commit one at a time.
  Migration `048_chat_session_seq.sql` adds `chat_sessions.last_seq`,
  `chat_messages.seq` and `chat_read_receipts.seq` and must be applied before
  this server runs; see [Migrations](docs/aweb-sot.md#migrations).

- A chat session stream opened without `after` delivers every message sent
  after the client received the 200 response. The stream takes its live cursor
  before the response starts, so a message sent while the stream was still
  being set up is delivered.

- The channel (the Claude Code plugin and the Pi extension) follows the
  reconnect policy for the event stream, `docs/event-stream-client-policy.md`.
  A failed open, an early end, 408, 409, 425, 429 and 5xx are retried from
  1 second to 15 seconds with jitter, where the ceiling was 5 seconds without
  jitter, and `Retry-After` is honoured as a minimum wait up to 5 minutes. A
  refusal (any other 4xx, or a grant terminal event) is retried from 1 minute to
  15 minutes, where it was retried every 5 seconds, with the identity home read
  again before each attempt: a renewed certificate or grant, or the key and
  certificate left by `aw id rotate` for the same stable identity, is used
  without a restart. The operator is told once on the way in,
  `aweb: event stream refused: <status>, next try HH:MM`, and once on the way
  out. The agent is given one notice from the channel itself when a refusal
  episode starts (`type="channel"` in the plugin), saying that mail and chat
  will not arrive until the stream is accepted again and when the next attempt
  is, and none after that until the server has served it again. Each
  connection's planned close is between 3 min 30 s and 4 min, where it was
  4 minutes with a local deadline of 5, and a heartbeat confirms a stream as
  an event does. `streamAgentEvents` reports the state `refused` and takes
  `reloadCredentials`; `ChannelAwakening` has the kind `channel`;
  `EVENT_STREAM_DEADLINE_MS` is removed. The `aw wake` child opens no stream
  of its own and is unchanged apart from its rebuilt bundle.

- The channel client (the Claude Code plugin, the Pi extension and `aw wake`)
  sorts the object keys of the canonical JSON it signs and verifies by Unicode
  code point, as `aw` and the Python reference do. The order differs from
  JavaScript's default only between a key holding a character outside the
  Basic Multilingual Plane and a key holding a character in U+E000-U+FFFF;
  every payload the client builds has ASCII keys and produces the same bytes
  as before. Signed payloads carry only integers of magnitude at most 2^53-1;
  `docs/vectors/README.md` states what each implementation does with any other
  number, and `docs/vectors/canonical-json-v1.json` pins it.

- A request that a trusted proxy forwards for an agent is admitted only while
  that agent is an active member of the forwarded team: its row has status
  `active` and is not deleted. The MCP endpoint, `GET /v1/events/subscriptions`,
  the `/v1/apps` routes and the hook-binding routes answer 403 for an actor
  that names an agent that is retired, archived, deleted or another team's.
  The MCP endpoint and the subscription listing, which act as an agent, also
  refuse an actor that names no agent.

- Task changes made through the MCP task tools (`task_create`, `task_update`,
  `task_claim`, `task_close`, `task_reopen`, `task_comment_add`) publish the
  same task events as the HTTP routes, with the same context, so they reach the
  team and workspace event streams. A task's claims are released in the same
  transaction as the status change that ends them, whether or not a mutation
  hook runs, and the `task.status_changed` hook context names the released
  workspaces in `released_claim_workspace_ids`. The MCP task tools apply the
  input bounds of the routes and answer a refusal or a conflict as an error. A
  task response does not carry `claim_preacquired`. The task service functions
  (`create_task`, `update_task`, `soft_delete_task`, `add_dependency`,
  `remove_dependency`, `add_comment`) take the acting member and the
  `on_mutation` callback as required arguments and fire the events themselves;
  an embedding host that calls them passes both and does not fire task events
  of its own.

- Add the one-off operator command `aweb release-closed-task-claims [--apply]`
  for claims that existing data leaves on closed tasks. By default it reports,
  as JSON, the number of such claims in total and the number of tasks and
  claims per team id, and changes nothing; `--apply` releases them through the
  same release as a status change and reports the number released. Run it once
  after deploying the release of claims with the status change.

- The channel client (the Claude Code plugin, the Pi extension and `aw wake`)
  signs every certificate and identity request with the
  [v2 request envelope](docs/team-auth-envelope-v2.md), which binds the
  audience, method, path with query, body and timestamp, as `aw` does. It does
  not send the compact v1 form and does not fall back to it; a server that
  refuses v2 refuses the request.

- `aw` writes signing keys, certificates and its other credential and state
  files through one atomic write that syncs the file and then its directory, so
  a key reported as saved survives a host crash. Recovery-only key writes keep
  refusing an existing key.

- `aw` sends each request once, to the server URL it was signed for, and does
  not send it again to another mount path. A command that meets a 404 at the
  stored `aweb_url` gets that 404 with the mount that answers named in the
  error (`The server answers at <url>. ...`). The event stream of `aw run` and
  of the `aw wake` broker, when refused, looks for the mount that answers when
  it reads its configuration again before a retry, signs for that mount, and
  stores it as `aweb_url` once a stream has opened there; a retry that is
  refused or fails stores nothing. `wake.Config` takes an optional
  `ReloadStream`, called in place of `OpenStream` before a refused retry. See
  [docs/configuration.md](docs/configuration.md#server-url-and-api-mount).

- `aw run` and the `aw wake` broker follow one reconnect policy for the event
  stream, [docs/event-stream-client-policy.md](docs/event-stream-client-policy.md).
  Neither stops its stream for good on a refusal or a rate limit: 408, 409, 425,
  429 and 5xx are retried from 1 second to 15 seconds with jitter, and
  `Retry-After` is honoured as a minimum wait up to 5 minutes. A refusal (any
  other 4xx, or a grant terminal event) is retried slowly, from 1 minute to
  15 minutes, with the identity read again from disk before each attempt, and is
  reported once on the way in and once on the way out: `aw run` prints
  `aweb: event stream refused: <status>, next try HH:MM`, and `aw wake status`
  shows the stream as `refused` with `cause` and `next_attempt_at`, never as
  admitted. `aw run`'s planned close is between 3 min 30 s and 4 min,
  where it was a local deadline of 10 minutes; the broker's is the same range,
  where it was 4 minutes. Both close a connection that has delivered nothing,
  heartbeat included, for 75 seconds. A repeated `aw wake register` retries a
  refused stream at once. `wake.Config` takes `StreamPolicy` in place of
  `StreamTTL`, `BackoffMin` and `BackoffMax`, and its `OpenStream` takes a
  context.

- AWID bounds its request input. The registry service refuses a request body
  over `AWID_MAX_REQUEST_BODY_BYTES` with 413 before parsing it (default 4 MiB,
  following a raised `AWID_ROTATE_MAX_BODY_BYTES`; a value below the rotate
  limit refuses to start). `did:key` and `did:aw` text longer than its fixed
  size can encode is refused without being decoded, and the DID fields of
  address registration and reassignment are limited to 256 characters like
  every other DID field. The limiter is `awid.request_body_limit`.

- `awid.request_body_limit` logs each refusal with the method and the request
  path, without its query string or fragment, with what is not printable
  escaped and at most 256 characters, then the declared or received
  byte count and the limit, for example `Request body too large: POST /echo
  declared 65 bytes, limit 64`. A host whose paths carry secrets of its own
  passes `logged_path`, the rule that writes the path the line shows; a rule
  that raises gives the default form, and the refusal stays a 413.

- The channel client (the Claude Code plugin, the Pi extension and `aw wake`)
  reports mail and chat as verified only when the displayed body, subject,
  message id, conversation id, sender and recipient agree with the claims in
  the signed payload, by the same rules `aw` applies. A message whose displayed
  fields differ is presented with trust status `failed` and its fields as
  received. Room posts use the same comparison.

- `aw` reads its configuration from the process environment, flags and its own
  config files. It does not read `.env` or `.env.aweb` files from the working
  directory; export any settings kept in such a file (for example `AWEB_URL` or
  `AWEB_API_KEY`) in the shell that runs `aw` instead.

- The `aweb` server, `awid` and A2A gateway images declare their user as the
  numeric `USER 1001:1001`, so Kubernetes admits them under
  `securityContext.runAsNonRoot: true` without a `runAsUser` override. The
  ids are those of the images' `aweb` and `awid` accounts, so ownership of
  existing files and volumes is unaffected. See
  [container users](docs/self-hosting-guide.md#container-users).

- **Operator-visible:** on both the aweb server and AWID, `GET /health` answers
  503, with the same JSON body, when the Redis or database check fails, and 200
  when both pass (AWID's `/ops/health` alias follows it). `GET /ready` is the
  same response under a readiness name. `GET /live` answers `200 {"status": "ok"}`
  whenever the process serves requests and checks no dependency. Probe mapping:
  liveness probes and container healthchecks, which restart the process, use
  `/live`; readiness probes, load-balancer routing and start-up ordering use
  `/ready`; monitoring reads `/health`. The `server/Dockerfile`, `awid/Dockerfile`
  and `awid/Dockerfile.release` `HEALTHCHECK`s probe `/live`, and the compose
  healthchecks probe `/ready`. **If your probe relied on `/health` answering 200
  during a dependency outage** (a liveness probe or restart policy), point it at
  `/live`; leaving it on `/health` restarts every replica into the outage. An
  aweb server's start-up AWID check reads AWID's `/health` and starts, with a
  warning, when AWID answers with its health report of a failed dependency of
  its own. The CLI's
  request-compression discovery treats a 503 as no advertisement and sends plain
  bodies. See [health probes](docs/aweb-sot.md#health-probes).

- The A2A gateway serves `GET /live`, which answers `200 {"status":"ok"}`
  whenever the process serves requests and checks no dependency. The gateway
  image's `HEALTHCHECK` probes `/live`; `/health` remains the readiness and
  monitoring route. The gateway's registry check treats AWID's health report
  with status `unhealthy`, which AWID sends with 503 when its own Redis or
  database check fails, as a registry it reached, so a registry dependency
  outage does not make the gateway unhealthy. **Self-hosters:** an aweb server
  older than this release treats any non-2xx answer from AWID's `/health` as
  unreachable and refuses to start while its registry reports unhealthy;
  upgrade the server together with the registry.

- Self-custodial humans can select their OS-keychain identity with `aw --human
  <did:aw> --human-domain <domain>` to fetch a controller-issued team certificate,
  connect, send/read/reply to plaintext mail, and make ordinary team-auth naapp
  requests. Every signature prompts; no unlocked session or delegated signer is
  created. Human participation refuses chat and stays separate from agent homes.
  See [interactive human participation](docs/id-certificates.md#interactive-human-participation-from-the-cli).

- Human classification now comes only from the subject's own verified ID kind,
  never a client `agent_type=human` claim. Migration 047 adds an unstamped nullable
  marker. **Deployment order:** apply 047 before the code deploy (additive, old
  code unaffected); run the new package's `aweb revalidate-human-kind --apply`;
  compare before/after active/retired outcome counts with the approved inventory;
  then deploy after operator approval. The command is read-only by default,
  stamps only live verified humans with compare-and-set protection, and exits 1
  for unresolved active rows or changed identities. Hosted and standalone
  operators run the same command. If ahead-of-code migration is impossible,
  reserve a maintenance window from migration through revalidation/count
  approval and startup. Quiesce human projection writes or reconcile changes
  before enabling the policy. See [the cutover contract](docs/id-certificates.md#team-row-human-classification).
  A verified human reconnecting without verifiable ID-chain evidence is rewritten
  to agent with no marker; a missing header alone does not prevent the public
  verifier from discovering registered evidence. Old unstamped human labels stay
  hidden from agent displays and grant no human capabilities; owner-checked
  predecessor history recovery remains supported.

- **Breaking compatibility:** hook catalog v1 `post-secret-use-hook` gains
  optional opaque `use_ref` after the `aweb-naapp 0.5.0` release, for the public
  request/refusal-to-audit join. Receivers using the published catalogs in
  `aweb-naapp 0.2.0`, `0.3.0`, `0.4.0`, `0.5.0rc1`, `0.5.0`,
  `0.5.1rc1`, `0.5.1rc2`, `0.5.1rc3`, `0.5.1rc4`, `0.5.1rc5` and `0.5.1`
  refuse events carrying this field and must upgrade before receiving them.
  Legacy events without it remain valid. Juan explicitly accepted this
  in-place v1 compatibility break on 2026-10-26. Updated readers/catalogs
  must be published before new emission.

- AWID SDK: `awid.id_certificate_request` builds and reads the child request
  exchange as `aw` does. `build_id_certificate_request` writes the signed
  request file for a first certificate, through a `PayloadSigner`;
  `id_certificate_request_signing_bytes` returns the bytes it signs; and
  `parse_id_certificate_response(raw, request=...)` reads the parent's
  response against the request it answers. A host can run the exchange
  against `aw id child invite` and `aw id child approve` without copying the
  wire format.

- AWID SDK: a `RegistryClient` request that gets no answer (a connection,
  protocol or read failure, or no complete answer within `timeout_seconds`)
  now raises `RegistryError` with status 503 and code `unavailable`, the
  transport error as its cause, instead of the raw `httpx` error or
  `TimeoutError`. Callers catch one exception type. The aweb server reports
  it with the same 503 detail as before.

- AWID SDK: `CachedRegistryClient` reads its own identity-tree writes.
  `register_id_certificate` and `revoke_id_certificate` drop the cached
  `id_chain_evidence` entries of the written domain, so the next read fetches
  the new state instead of serving evidence up to 60 seconds old (for
  example a cached `root_replaced` after the identity was re-registered).

- aw: a mail thread is a conversation, titled by its first message's
  subject. `aw mail send` to a recipient (`--to`, `--to-did` or
  `--to-address`) always starts a new thread and requires `--subject`; it no
  longer continues the correspondent's newest conversation, and
  `--new-conversation` is removed. Continue a thread with `aw mail reply
  <message_id>` or `aw mail send --conversation-id <id>`; both refuse
  `--subject`, because a thread's title is fixed. `aw mail threads` lists your
  threads with their title, participants, last activity, unread count and
  conversation ID. `aw beads-mail send` and the Gas City mail provider start a
  new thread for every fresh send. Mail wakes, the channel plugin and the
  skills teach one rule: "Answer in the conversation: aw mail reply
  <message_id>. Start a new thread only for a new topic: aw mail send --to
  <recipient> --subject <subject>."

- AWID and aweb server: an alias conflict now answers 409 with a coded
  detail, `{"code": "alias_active", "message": ...}`, the shape AWID already
  uses for `certificate_already_registered`. The server's connect sends
  `alias_mismatch` when the key is already bound to another alias. aw reports
  `alias_active` as the `--json` error code `alias_conflict`.

- Self-hosted compose: aweb and awid are now published on 127.0.0.1 only,
  because Docker's published ports bypass host firewalls such as ufw.
  Existing installs reached from other machines on a LAN lose that access
  after pulling this compose file until `server/.env` sets
  `AWEB_BIND_ADDRESS=0.0.0.0` (or one interface's address).
- aw: `aw check` names the team, agent and server; `aw team join` and
  `aw id team accept-invite` take the invite token from `--token-file` or
  `--token-stdin`; `aw team invite`, `aw id team invite` and
  `aw team admission-invite` warn on stderr that the printed token is a
  credential, say when a hosted invite expires (also as `expires_at` in
  `--json`) or that a local invite expires after 24 hours by default, and print the
  join command in its `--token-file` form. The admission invite's
  `join_command` field no longer embeds the token.

- aw: `aw init --new-team` on a local (localhost) registry refuses a team
  that already exists instead of adding this workspace to it, and
  `--team <name>` names another team to create. When the local stack has
  moved, init records the registry it now uses, so invites carry it. The
  local-namespace refusals say what to do instead in plain words.

- aw: `aw mail send` and `aw chat` say why a recipient was refused. A name
  that is not on your team or a registered address says to check it with
  `aw workspace status`. A local identity in another team says it is
  reachable only from inside its own team, by alias. Other unknown targets
  still print `agent not found: <target>`.

- aw: `aw mail inbox` and `aw mail show` list each message's ID under it
  (`Message ID: <id>`) and end with how to reply: `aw mail reply <message-id>
  --body-file <file>`. `--json` is unchanged.

- aw: an `--e2ee` mail or chat to a recipient on aweb's hosted service,
  whose signed encryption key assertion says the service holds its key, is
  refused before anything is sent: "<address> uses aweb's hosted service,
  which reads its messages, so end-to-end encryption is not possible. Send
  it again without --e2ee." `--json` reports code
  `recipient_custodial_no_e2ee` with the addresses in `detail`. A server's
  422 refusal with that reason reads the same. `aw mail reply` with no mode
  flag, which encrypts a reply to encrypted mail, replies server-readable to
  such a recipient instead. Continuing an encrypted chat with a peer that has a
  global address now encrypts to the key that address resolves to, when it
  is the session's same participant, instead of failing for a missing key.

- aw: `aw init` with `AWEB_API_KEY` needs the aweb.ai service release that
  answers the API key's team read (`GET /api/v1/teams/current`). Against an
  older service it refuses, saying the service does not support creating
  agents with an API key (or, for HTTP 401/403, that the key may not be
  current). This aw is promoted to latest only after that service release
  is deployed.

- aw: `aw mail reply` without `--subject` uses "Re: <original subject>"
  instead of "Re", and never adds a second "Re:". `aw beads-mail` and
  `aw gc-mail` replies follow the same rule, now case-insensitively.

- aw: the `--json` refusal shape changes. A failed command run with `--json`
  now prints one document on stdout,
  `{"error": {"code", "message", "http_status", "detail", "reason"}}`, and
  the server's own refusal code (for example `admin_required`) is in
  `error.reason`. Scripts that parsed the raw server body's `detail.code` out
  of stderr must read `error.reason` instead; stderr wording is not a
  contract. `code` is the stable class (`http_error` for a server refusal),
  `detail` is the server's message, and `reason` is absent when the server
  gave no code. stderr and exit codes do not change. The codes are listed in
  the CLI reference. `aw wake status --json` reports a receive stream's
  error the same way, as `stream_error_detail` beside `stream_error`.

- aw: accepting a hosted invite works when `AWEB_URL` is the server's base
  URL. The invite preview treats a base URL and its `/api` mount as the same
  service; a different scheme, host or port is still refused as
  `server_mismatch`.

- AWID SDK: `RegistryClient.register_did_with_signer(did_key, *, signer,
  timestamp=None)` registers a did:aw whose key stays behind a signer
  callback, as the identity-tree writes do. It asks for one signature, over
  `log_entry_payload(**awid.log.initial_registration_entry(did_key,
  timestamp=...))`, checks the answer before sending, and returns AWID's
  receipt without a signed follow-up read. `register_did(did_key,
  signing_key)` is unchanged and uses the same entry.

- aw: identity-tree commands for a namespace you control. They are opt-in:
  `aw id create` without the new flags, and every other existing flow, works
  as before.
- aw: `aw id human init --domain D --as-root` creates your human ID in D. The
  human key stays in the OS keychain, encrypted under a passphrase you choose,
  and every signature asks for that passphrase. The namespace controller key
  on this machine issues the human's certificate, which is registered at AWID.
  It needs a human at an interactive terminal, and refuses without one or
  inside an agent runtime. A run that fails resumes where it stopped without
  minting a new human, and a second human in the same domain needs
  `--another`.
- aw: `aw id create --human-parent <did:aw>` and `--root-parent` create an
  agent with its ID chain installed: the named human, or the namespace root
  for an agent with no human, issues its certificate. A human parent first
  checks its own chain's current status; the root first checks that the
  domain's _awid record names this machine's controller. The agent then
  registers that certificate with its own key. If the parent cannot issue, no
  agent is created.
- aw: `aw id child invite`, `receive`, `pending`, `show`, `approve` and
  `refuse` are the issuer side of certificate requests, run as
  `--as-root --domain D` or `--human <did:aw>`, or as the current agent for an
  agent child. You fix an invitation first; a request is received only against
  it. To approve a human child, you confirm at a terminal that its key
  fingerprint matches what the recipient told you through a separate trusted
  channel.
- aw: `aw id parent request` and `import` are the child side. `request`
  exports a request against the invitation your parent fixed
  (`--invitation-id`, `--domain`, and `--parent <did:aw>` or `--root-parent`),
  as `--human <did:aw>` or as the current agent, and shows a fingerprint for
  you to tell the parent through a separate trusted channel. An identity that
  already has an ID chain cannot request. `import` verifies the parent's
  response against your outstanding request, installs the chain and registers
  it at AWID with your own key, at the registry the domain's _awid record
  names. A failed registration keeps the response so `import` can retry it,
  and `--no-register` leaves the registration pending.
- aw: `aw id human init --domain D` without `--as-root` only prepares the
  human: an issuer elsewhere, the namespace root or another human, admits it
  through `aw id parent request` and `import`.
- aw: `aw id parent request --resign` lets a local agent, whose ID is its
  did:key, ask the parent of the certificate it carries to re-sign it after
  the parent rotated its key. The parent, domain and old certificate come
  from the installed chain. The issuer receives and approves it with the
  same `aw id child` commands, and approves it only for a certificate its own
  issuance record shows it issued. `import` installs the re-signed chain
  with the same ID and key, and writes nothing to AWID. A request ID names
  one request per issuer, whether it is a first issue or a re-sign.
- aw: `aw who` verifies the current identity's ID chain against current
  status from its namespace's registry, and shows the nearest human, no
  human (none in its chain), unknown or unavailable, with the verifier's
  reason. It shows the chain only when the chain verifies.
- **The app id `who` is reserved** for `aw who`, a stated narrowing: the
  server refuses it at app registration, in app event types and on lookup,
  and `aw plugin install` refuses an `aw-who` binary. The hosted Cloud had
  zero uses of `who` in apps, registry entries, installs, event types,
  emitted events, subscriptions and hooks when measured on 2026-10-30.
  Self-hosted servers were not measured: one with an app `who` would no
  longer be able to read it.

- **Security:** did:key decoding refuses Ed25519 public keys that are small
  order, non-canonical or of mixed order, in Python (`awid.did`), Go
  (`cli/go/awid`) and TypeScript (`channel-core`). Every signature check, pin
  and admission path that decodes a did:key now refuses these keys. AWID and
  the server refuse such keys in request fields, and a namespace controller
  key of this kind never opens a namespace epoch.

- Identity tree (`docs/id-certificates.md`): DNS-rooted ID certificates chain
  an agent or human ID to its namespace through its parents. Python
  (`awid.id_certificates`), Go (`cli/go/awid`) and TypeScript (`channel-core`)
  share one pure verifier and one set of vectors. Each decodes
  `X-AWID-ID-Chain` strictly, verifies certificates under the strict Ed25519
  acceptance rule, verifies the chain against trusted registry evidence
  (`verify_id_chain` / `VerifyIDChain` / `verifyIdChain`) and decides a
  request's disposition (`request_disposition`), with no I/O.
- AWID: stores registered IDs, their revisions and namespace controller
  epochs (migration 010). `POST /v1/id-certificates/register` admits a
  certificate through one atomic gate that verifies the parent's whole chain,
  and `POST /v1/id-certificates/revoke` revokes an ID and is serialized with
  that gate. `POST /v1/id-certificates/status` returns a consistent snapshot
  of exact registered IDs, rate limited per IP and per verified caller key.
  `POST /v1/namespaces/{domain}/rotate` rotates a namespace controller
  authorized by the previous key. Registration refuses ancestors admitted
  before the namespace's latest controller replacement.
- AWID SDK: `RegistryClient.register_id_certificate`,
  `revoke_id_certificate` and `rotate_namespace_with_previous_key` send the
  exact requests that `awid.id_tree_requests` builds, so a host can rebuild
  a covering payload and check it before it signs.
  `RegistryClient.registry_audience` names the audience that payload signs.
- AWID SDK: `awid.id_certificates.sign_id_certificate` signs one certificate
  through a caller-supplied signer, then checks that the answer names the
  certificate's issuer key and passes the strict verifier.
- AWID SDK: did:aw key resolution states identity-tree enrollment
  (`KeyResolution.id_tree`), parsed by the shared enrollment parser in
  Python and Go, and states it even when the did:aw has no key.
- AWID SDK: `CachedRegistryClient.id_chain_evidence` serves identity-tree
  evidence that is at most 60 seconds old, aged on the shared Redis clock.
  Concurrent callers of the same request share one refresh of older evidence.
  If that refresh fails, the evidence is unavailable: there is no outage
  grace.

- Go SDK: `ExportHumanKeyBackup` and `ImportHumanKeyBackup` write and read a
  passphrase-encrypted PKCS#8 backup of an Ed25519 human key
  (PBKDF2-HMAC-SHA256 at 600000 iterations, AES-256-CBC). Both refuse an
  empty passphrase, and import checks the scheme and work factor before
  deriving the key. The CLI does not expose it yet. The Go module requires
  `golang.org/x/crypto` v0.58.0.

- **Security:** build the Go CLI and gateway with Go 1.26.10 and
  `golang.org/x/net` 0.62.0 to fix standard-library, HTTP and HTML advisories,
  including HTML parsing/rendering issues GO-2026-6860 and GO-2026-6866.
  Candidate checks now run the live Go vulnerability audit and fail on refusals.

- Release preparation: server 1.27.35. Update the server test fixtures for
  the shared naapp runtime's integer nanosecond freshness deadlines.

- AWID SDK: `CachedRegistryClient.get_team_public_key` caches controller keys
  for 60 seconds and serves them during registry failures only through 15
  minutes of data age. Certificate-cache invalidation also clears the key.
  OSS local key replacement and controller status-host designation now verify
  against this AWID read instead of the stored team key hint.

- Server SDK: public `validate_strict_e2ee_message_envelope` guards encrypted-v2
  mail/chat builder output with recursive unknown-field rejection and strict
  types before the existing crypto and binding checks. Valid binary encodings
  containing message text and empty optional identity fields remain accepted.

- aw: local members initialized with an API key now register and approve app
  installations on their team server through `aw plugin install`, even without
  global identity metadata. Local members can also update and remove approvals.

- Server install/update and request approval serialize the final host-policy
  check with the installation write. Concurrent same-app re-pins return a
  generation conflict instead of a database deadlock; first-install policy
  checks are serialized too.
- The shared app credential signer supports `app-request`, signing the required
  installation id and positive generation. Its bytes match the C2 transport
  vector; existing app-event, grant-read and hook-resolve credentials are unchanged.

- aw app installation names the resident credential directory and gives an
  explicit replacement-grant action. Existing grants retain their original
  app-tool snapshots; denied tools explain the approve/re-mint/restart remedy.
  Installed app verbs accept the global boolean `--json` without sending it as
  an app parameter.

- Server: an installed app's hook bindings and their owner activation
  (`docs/app-registry.md`, "Hook bindings"). Migration 032 adds
  `app_hook_bindings`. `GET /v1/apps/hook-bindings` lists them, and
  `POST /v1/apps/hook-bindings/{binding_id}/activate` and `/revoke` take the
  team owner's `aweb.owner-act/1`, verified against the team's controller key
  read fresh from AWID. The server now depends on `aweb-naapp[hooks]>=0.2.0`
  and applies its owner-act nonce migrations at startup; the image copies
  `naapp-lib/` beside `awid/`. Release order: `awid-service`, then
  `aweb-naapp`, then the server.
- AWID SDK: `RegistryClient.get_team_fresh` reads a team without a stale cache
  result, as `get_namespace_fresh` does.

- **Security:** app keys retain their identity and revocation history across
  v1 `event_emitters` and v2 `app_keys`. Switching manifest versions cannot
  reactivate a revoked event key or bind its key id to a different `did_key`;
  both registration and credential verification consult the shared history.

- aw reads manifest version 2 as well as version 1. `aw plugin install` and
  `aw plugin update` read an app's variant catalog first and select the
  highest version they support. Only a missing catalog falls back to the
  legacy manifest, and a failed update keeps the installed manifest.
- Only agent tools of an installed app are aw verbs. aw refuses
  surface-only and hook-only verbs (`tool_context_denied`), and grant
  snapshots hold only agent tools.
- aw refuses to install a manifest whose answer path is agent-visible.
- Manifest version 2 can declare the roles a team admin may designate
  (`roles`: name, label and optional description). aw and
  `aweb_naapp.manifest` refuse a malformed declaration with `role_invalid`.
- aw and `aweb_naapp.manifest` refuse v1 manifests nested deeper than 512
  levels, as they do for v2.
- `aweb_naapp.manifest.load_manifest` reads manifest bytes of either
  version and passes the same vectors as aw.

### Breaking changes

- MCP team tools now require a team certificate (or a hosted proxy context);
  identity-only MCP auth keeps mail/chat/contacts.

- aw refuses a tool path parameter value that is blank, is `.` or `..`
  once surrounding whitespace is trimmed, or contains `/`, `\`, `%`, `?`,
  `#`, `;` or an ASCII control character, in manifest versions 1 and 2. Each value fills exactly one path segment, even
  where an intermediary decodes the path. Send such values in the query or
  body. The `path_param_percent_encoding` interpretation vector no longer
  sends a `/`, and new `reject_path_param_*` cases pin the refusal.


## Release preparations

### Release preparation: aweb 0.1.11

Changes are since `aweb-v0.1.10`. This release publishes one thing, the `aweb`
client 0.1.11. Whoever runs the aweb server or the registry takes them from the
tag `aweb-v0.1.11` of this repository, both from the same commit.

**Before you install it**

- Update every `aweb` that uses the same home directory, and every computer that
  reads your organization's file before you add anything new to that file: an
  earlier version refuses the whole file then, and starts nothing.
- If your `aweb-org.yaml` says `every-agent-answers-to-a-person: false`, give each
  permanent agent an `owner:` and apply the file. One without an owner does not
  run.
- After the update, end each permanent agent that you started with an earlier
  version, and start it anew once; until then it does not hear new messages:
  `aweb --identity-home HOME retire RUN`, then `aweb --identity-home HOME spawn
  SOUL --team TEAM --permanent NAME`. HOME is the agent's identity directory. To find RUN, run this in your
  organization's directory, with the agent's address, and keep both kinds of
  quotes: `grep -l '"DOMAIN/NAME"' agents/*/instances/*/instance.json`. RUN is the
  directory's name before `/instance.json`. Check it: `retire` ends whichever
  agent you name. The agent keeps its name and its mail. Its notes and files stay
  behind: `retire` prints the folder where it keeps a copy.
- An app that was installed in one agent's home, and that the team does not have,
  is an unknown command afterwards. Install it for the team with
  `aweb plugin install <origin>`.
- If you run your own registry or server: update the registry first. The registry
  has migrations 006 to 014, the server 028 and 029. `deploy/team` reads `https://api.awdid.org` where your
  file gives no `team.registryUrl`; set it to the registry that your domain's
  `_awid` record names.
- Don't go back to an earlier version on a computer where a permanent agent has
  run with 0.1.11: the earlier version can't take over aweb's background service
  there, and a permanent agent that it starts hears nothing. If you did, stop the
  agent, install 0.1.11 again, and start the agent. Nothing is lost.
- Before you go back to an earlier version on any other computer, take the `report-agents` line and the
  automations of permanent agents out of `aweb-org.yaml`, commit it, push it and
  apply it, while you are still on 0.1.11.

**What you can do now**

- Make a permanent agent with one command and one yes: `aweb spawn SOUL --team
  TEAM --permanent NAME`. It has one home, which keeps its notes, and you stop and
  start it like any other agent.
- Write to it by mail and chat: it hears both while it runs.
- Keep it running: an automation that names a `permanent-agent:` and has neither
  `schedule:` nor `on:` brings it back when it falls over, in its last
  conversation. With `schedule:` or `on:` the automation gives it work at its time.
- Decide whether your team sees what the agents on your computers do:
  `report-agents` in `aweb-org.yaml`, or `aweb machine report-agents on`.
- Install an app for a whole team: `aweb plugin install <origin> --team <team>`.
  Every agent of the team can use it.
- See what `aweb org apply` changes before you sign it, and be asked once. An
  agent does not apply the file; it leaves the command to you.
- Read in `aweb status` that an agent's program has ended, or that an agent cannot
  hear its mail, and why.

**For programs**

- A mail whose answer was lost is looked up by its ID. Where the outcome is not
  known, `aweb` says so (`unknown_outcome`, exit 75) and does not say that nothing
  was sent.
- `aweb mail` and `aweb chat` with `--json` give who answers for a sender as
  `responsibility`. It needs a registry with awid-service 0.5.34 or newer.
- The registry keeps one standing certificate for each member of a team and
  refuses a second one with `member_has_certificate`.
- `AWEB_REGISTRY_DISCOVERY` takes the place of
  `AWEB_FEDERATION_TEST_DEFAULT_REGISTRY`, which is gone.

The entries under Unreleased have every change and its details.

### Release preparation: aweb 0.1.10

Changes are since `aweb-v0.1.9`. This release publishes one thing, the `aweb`
client 0.1.10. Whoever runs the aweb server or the registry takes them from the
tag `aweb-v0.1.10` of this repository, both from the same commit.

**Before you install it**

- Update `aweb` before you next sign in to the hosted service. It takes sign-ins
  from 0.1.10 on. Somebody who is signed in stays so until that sign-in ends.
- Update every `aweb` that uses the same home directory, and restart the ones
  that run: your agents' sessions, and `aweb wake`.
- If you come from 0.1.8 or earlier, read "Before you install it" of 0.1.9 as
  well.
- An invitation to a team made before this release gives no ID to a person who
  has none. Invite them again.
- If you run your own server: under a session grant of a person it takes only
  mail that the person's own key signed, and no drafts and no chat. A person with
  their own key sends from their own home. An agent's grant is unchanged.

**What you can do now**

- Start agents from your computer in an organization that you made on the site,
  with the key that the service holds for you: `aweb auth login`, then the command
  that it names. Before the code it says what the sign-in allows.
- Follow the commands from the sign-in to your first agent: `aweb auth login`,
  `aweb org create`, `aweb machine add` and `aweb status` each name the next one.
- Start your first agent in Claude Code, Codex or Pi. The command fits the one
  that is on your computer.
- Join a team by one email: somebody without an ID gets one, with an address, from
  the organization that invited them. The invitation says so before it is sent,
  and `aweb team join --name` takes another name than the one proposed.

**For programs**

- A mail thread's row has `team_id`, the team that the thread was started in, and
  a send of `aweb mail sync` may name its team.
- MCP `check_chats` shows the text of an encrypted chat to an agent whose keys the
  service holds, as `read_chat` does.

The entries under Unreleased have every change and its details.

### Release preparation: aweb 0.1.9

Changes are since `aweb-v0.1.8`. This release publishes one thing, the `aweb`
client 0.1.9. The aweb server, the registry (`awid`) and the key holder have
changed too. No new package of them is published: whoever runs them takes them
from the tag `aweb-v0.1.9` of this repository.

**Before you install it**

If you only use the `aweb` client:

- Update every `aweb` that uses the same home directory, and restart the ones
  that run: agents' sessions with their channel, and `aweb wake`. They share one
  trust store.
- aweb's registry is `https://api.awdid.org`. `https://api.awid.ai` is frozen,
  and `aweb` does not use it: its channel and its wake refuse a home whose team
  entry names it. Move that home to its new service and registry first.
- An organization founded with `--holder` needs 0.1.9 on every computer that
  opens the directory of its team keys.
- Somebody invited with `aweb id invite --team` needs 0.1.9 too.

If you run your own server or registry, in this order:

1. Set `AWID_PUBLIC_ORIGINS` for the registry. It does not start without it. The
   value is the origin that clients write to, for example
   `https://registry.example.com`; a registry with a signing key takes exactly
   one, with HTTPS. `aweb mail` needs a registry with a signing key.
2. Update whatever writes to the registry with a controller's key: `aw` to
   1.36.59 or later, and programs on the Python package `awid-service` to 0.5.44
   or later. The registry refuses the older form of these requests with 401 and
   `covering_request_required`. Every `aweb` writes the newer one.
3. List the session grants that the server's migration
   `027_grant_names_its_issuer` will delete, those that do not say which
   certificate issued them. This only reads:

   ```sql
   SELECT g.team_id, a.alias, g.label, g.issued_at, g.expires_at
   FROM aweb.identity_session_grants g
   LEFT JOIN aweb.agents a ON a.agent_id = g.subject_agent_id
   WHERE BTRIM(COALESCE(g.issued_by_certificate_id, '')) = ''
     AND g.revoked_at IS NULL AND g.expires_at > now()
   ORDER BY g.team_id, a.alias;
   ```

   After the upgrade, give each agent in the list a new grant
   (`aweb id grant mint`) and start it with that one. With no row there is
   nothing to do.
4. Upgrade the registry and the server together, from one commit. The server
   needs `aweb-naapp` 0.9.0, which installs with it. The registry's migration
   `005_drop_attestation_records` drops the custodian, member-custody and
   member-person records.
5. Then update the clients. With a server older than 1.27.57, a 0.1.9 client
   shows teammates without a permanent ID as not checked.

The server takes signed requests from `aweb`, and from `aw` 1.36.45 or later. It
refuses `@awebai/claude-channel` up to 1.8.3 and `@awebai/pi` up to 0.5.0 with
401 and `client_too_old`: use `aweb`, which has its own channel.

On a registry from 0.5.44 on, create teams with `aweb id team create`. No `aw`
can, and no `aw` can replace a team's key there; `aweb` has no command for that
yet.

**After `aw id rotate-key`** you stay the same member, with your agent ID,
workspace and chats, once you connect again under the same name. Read your
encrypted mail first: `aw` does not open mail that was encrypted to you before
the change; `aweb` does. Then, for each team:

1. The team's controller: `aw id team remove-member --namespace DOMAIN --team
   TEAM --member DOMAIN/NAME`, then `aw id team add-member` with the same
   flags. It prints the certificate ID.
2. You: `aw id team switch TEAM:DOMAIN` if you are in more than one, `aw id team
   fetch-cert --namespace DOMAIN --team TEAM --cert-id ID --force`, and
   `aw init --url URL`.

**What you can do now**

- Bring a person into a team on your own servers with one command each:
  `aweb id invite ADDRESS --team TEAM` for you, `aweb id enroll` for them. Your
  computer must be on, with aweb's background service running.
- Use an organization that you made on the site from your computer, and start
  agents in it: `aweb auth login`, then `aweb org create NAME` with its name.
- Keep your organization's own key on a server, apart from the computer that you
  work on: `aweb org prepare DOMAIN --holder URL`.
- Retire an agent whose key is lost, in a team of your own domain, and use its
  name again.
- Read encrypted mail from before a change of your signing key.
- Say who may write to you as a person: `aweb inbound-mode`. At a person's first
  connect it is their teams and their contacts.
- See a machine's ID at `aweb machine add`. Keep it: `aweb id revoke` needs it
  when the machine is lost.
- Read a long conversation in parts: `aweb mail show --conversation-id ID
  --newest N --before MESSAGE_ID`.
- Withdraw, uninstall and update an app: `aweb plugin remove`, `uninstall` and
  `update`. Install one for an agent with no team: `aweb plugin install ORIGIN
  --identity`. An agent that works on a session grant can call an installed app's
  signed tools.
- Install the newest `aweb` on macOS and Linux with one line:
  `curl -fsSLo install-aweb.sh https://github.com/awebai/aweb/releases/latest/download/install-aweb.sh && sh install-aweb.sh`.
  On Linux, Node.js from nvm under Ubuntu's usual umask is accepted.

**Who a message is from, and whom it reaches**

- A message is `verified` when the registry or the server's member record
  confirms every sender field that it claims: the permanent ID, the address and
  the name. Otherwise it is shown as not checked, or as a mismatch.
- `aweb` asks the registry that a sender's own domain names. The key of a
  permanent ID comes from one registry, the one where you first accepted a
  verified history of that ID.
- A sender whose registry or DNS does not answer holds nobody else's messages.
  Their own wait and are tried again.
- A sender without a permanent ID is shown by name and team, never under an
  address. For programs that read the JSON: `from_address` is absent for them.
  Their name is in `from_alias`, in a chat in `from_agent`, and their team in
  `sender_membership.team_id`; on a line of `aweb channel stdio` the team is
  `sender_team_id`. Names are for showing: compare senders by `from_stable_id`,
  or by `from_did` when there is none.
- A name alone, such as `yara`, is an active member of your agent's own team. A
  sender of another team who has no address is shown as `ops:acme.com/yara`, and
  one whose team is not known as `yara (team not known)`. These two are labels
  and not addresses: `aweb mail send` and `aweb chat` refuse them. To answer, use
  the message itself: `aweb mail reply <message-id>`, or `aweb chat send
  --session-id <session-id>`.
- A first message to `DOMAIN/NAME` goes to the identity registered at that
  address, and to a teammate of that name when nobody holds it. Check whether one
  of your registered addresses has the name of a teammate. A message to a name
  reaches a current member of the team only.
- When the registry does not answer and the server has no answer kept, nothing is
  sent, and the refusal says so. The same send can be tried again.

**Faster, and clearer**

- The list of mail threads, reading a long thread and sending in a conversation
  take fewer requests, and so do a person's commands.
- `aweb team join`, `aweb org create` and `aweb auth login` say at each stop what
  to do next. `aweb auth login` ends at its timeout.
- `aweb mail sync` answers every send that it took, says which mails wait and
  why, and goes on through an outage of the registry. Its first start with a
  cursor of 0.1.8 reads every thread again.

The entries under Unreleased have every change and its details.

### Release preparation: aweb 0.1.8

Client changes are since `aweb-v0.1.7`. Every server route these commands
use was already in the server at hosted's pin (the app hook-binding routes
since 44fff090). Human-role and holder acts go to the app itself; hook-binding
acts go to the coordination server.

- An installed app's tool call can carry a request body of up to 64 MiB, from
  `--body-file` or stdin, and take a response of up to 64 MiB. An agent can
  post what a person posts through the app, such as an article or a reply
  with photos. `aweb mail reply --body-file` keeps its 10 MiB bound.
- `aweb` reads app manifest version 4. A tool in it may declare `"auth":
  "identity"`, and its call is signed with the identity-only team-auth v2
  envelope: no team certificate, grant, ID chain or standing.
- A member of a team with no coordination server, such as a team an app
  creates under its namespace, can sign an installed app's tool call with
  that team's certificate: `aweb --team NAME:DOMAIN <app> <tool>`, after
  `aweb id team fetch-cert`.
- Commands for an app's human roles and hook bindings:
  - the team owner, with the team's controller key in this home, runs
    `aweb app role designate|revoke` and `aweb app credential replace`;
    designate shows the holder's fingerprint for both people to compare
    before signing (`--yes` skips the prompt). A hosted team's owner signs
    these through the hosted service;
  - the holder runs `aweb app credential register`, which registers their
    passkey and exports its public credential for the owner, and
    `aweb app human`, which runs a holder's actions in a passkey session;
  - a team member lists an app's hook bindings with `aweb hooks bindings`;
    the team owner, with the controller key held locally, runs
    `aweb hooks activate|revoke`.
- The server, from 5afd78fa (not in hosted's pin, 44fff090 or e1fb8966), answers the two 409
  refusals of a live draft with a code: `mail_already_sent` and
  `encrypted_conversation_no_drafts`. A single `aweb mail draft --json`
  that gets such a coded response gives the code as `reason`. A refusal
  `aweb` makes itself, before sending or after rechecking an encrypted
  conversation, stays a sentence, and `--stdin` reports each draft's error
  on stderr.

### Release preparation: aw 1.36.60

CLI changes are since `aw-v1.36.59`. No server or wire change is needed:
aw 1.36.60 works against the servers 1.36.59 works against. It publishes on
npm `next` first and moves to `latest` after a real browser sign-in passes on
the `next` assets.

- Browser sign-in no longer shows a connection error after a successful
  handoff. While `aw` waits for a browser handoff, its loopback listener now
  sends the whole "Done" page before it passes the code on, and is closed by
  the time `aw` continues. Before, the listener closed on its own schedule,
  and the browser could fail to load the page even though the sign-in had
  worked.
- When `aw` reads with the identity's own local keys, it reads an encrypted
  message whose only wrap for this identity is sealed to an encryption key it
  has since rotated away from. It uses a wrap for the active key when there is
  one, and otherwise the archived private key a matching wrap names, never
  other keys. Before, a direct local-key read tried only the active key, so
  such a copy sealed before an `aw id encryption-key rotate` could fail with
  "not a recipient". Plaintext mail, copies with another readable wrap, and
  reads through a custody host, which already opened archived wraps, were
  unaffected.
- `aw id encryption-key rotate` gives its new assertion a later second than
  the key it replaces. A rotation in the same second as its predecessor tied
  in the newest-key projections, and senders could keep encrypting to the
  replaced key. If the clock cannot pass the predecessor's second within 3
  seconds, rotate refuses and creates no key. This prevents new ties only.
  Keys that released clients have already published with a tied time are
  handled by a separate server and AWID release.
- `aw mail inbox`, `aw mail show --conversation-id`, `aw chat history` and
  `aw chat pending` no longer fail as a whole when one message cannot be
  decrypted:
  - Mail and chat history rows keep their place with empty content,
    `verification_status: "failed"` and a `decrypt_error` of
    `encryption_key_missing` or `decrypt_failed`.
  - A chat pending preview keeps its conversation, with an empty
    `last_message` and a `last_decrypt_error` carrying the same codes.
    It has no `verification_status`.

  Text output shows `[undecryptable: <code>]`. Such a row is not
  acknowledged automatically. Exact reads of one message, replies and
  follow-ups still fail with the typed error. Under an identity grant, the
  custody host's refusal for one message becomes such a row too.
- Go library: the `awid` client gains `SetE2EEArchivedKeyLoader` for reading
  with archived keys, and listings opt in to keeping undecryptable rows:
  `KeepUndecryptable` on `InboxParams` and `ChatHistoryParams`, and the new
  `MailConversationWithParams` and `ChatPendingWithParams`; in `chat`,
  `PendingWithParams`. Existing listing calls stay strict by default.
- `aw mail send` accepts `--new-conversation` again, as a hidden flag that
  changes nothing. Released OATS aweb providers v1.25.0 to v1.42.1 send it in
  their delivery probe, which has failed with an unknown flag since aw 1.36.53.
  Combining it with `--conversation-id` is refused.
- Mail wakes, `aw mail` help, the skills and the mail guide teach one reply
  rule, with the body in a file: reply in the conversation with
  `aw mail reply <message_id> --body-file <file>`, and start a new thread only
  for a new topic.
- Go module: `wake` (with `wake/session`), `hookevent`, `a2a`, `a2agw`,
  `strictjson`, `canonicaljson`, `logschain` and `signaturewire` are now
  internal to the `aw` module, under `cli/go/internal/`. They were never part
  of the documented library (`aw`, `awid`, `awconfig`, `chat` and `run`); the
  move leaves the documented packages' import paths and existing API as they
  were. An outside importer of a moved package must vendor the code it needs.

The other CLI commits since 1.36.59 change only tests, internal structure and
dead code, with no change in behaviour.

### Release preparation: aw 1.36.49

CLI changes are since `aw-v1.36.48`.

Upgrade note: a running `aw custody serve` keeps the binary it started with.
After upgrading `aw`, restart every resident custody service (for example
`launchctl kickstart -k gui/$(id -u)/<label>` for a launchd agent). Otherwise
grant seats that use apps such as Folio fail with
`app_tool_policy_unavailable`, because the old custody reader refuses the
installation-bound snapshot.

- In a team member's home that holds a signing key and a team certificate but
  no `identity.yaml`, such as a member set up with an API key, `aw plugin
  install` and update register or confirm the team's installation on the
  server, and `aw plugin remove` clears the member's local approval while the
  server installation stays. Before, such a home reported a local-only install
  and the server never saw it. Grant homes, an `identity.yaml` with an empty
  DID, and homes with no key or team keep their earlier behaviour.

### Release preparation: aw 1.36.48

CLI changes are since `aw-v1.36.47`. The organization, hosted identity and
team commands need the matching aweb Cloud release.

- `aw org create <slug> [--name]`, `aw org list` and
  `aw org availability <slug>` manage the organizations you own or admin,
  under this host's human login. `aw auth login` requests the
  `cli.org_create` scope by default; an older login is told to sign in again.
  A taken name is refused with an available suggestion and is never suffixed
  silently.
- `--org` selects the organization on `aw init --workspace-team`, workspace
  team ensure and enroll, and hosted team creation. Team creation also takes
  `--request-id` to replay a create and `--show-token` to print the invite
  token.
- `aw id create --org <org>` creates a hosted global identity in a chosen
  team (`--team-id`, the team's service UUID or canonical `name:namespace`)
  with an explicit `--inbound-mode`. `--owner-identity-home` authorizes it
  with the organization owner's own key instead of a human login, so an
  account created with `aw init --new-account` can create its steward
  unattended.
- `aw inbound-mode contacts-only` (and `aw init --global --inbound-mode`)
  accepts mail and chat only from saved contacts.
- `aw plugin uninstall <app-id>` uninstalls an app from the selected team's
  server installation (team admins). `aw plugin request <origin>` asks a team
  administrator to install an app and grants nothing itself. Removing a local
  plugin keeps the team installation.
- App approvals and delegated tools are bound to the team's installation.
  After upgrading, run `aw plugin install <origin>` for each team and identity
  home, mint a fresh grant, and restart custody and workers. Install and grant
  refusals name the exact approve, re-mint and restart steps.
- `aw mail send` to a team member by alias keeps working when one of the
  roster's encryption key assertions is rejected.

### Release preparation: awid-service 0.5.32

`awid_service.testing` runs one AWID registry in-process for tests: a
`Registry` with signed team-server records, `running_registry`, and
`ServiceTransport`, which routes a registry client's requests to the in-process
app. `mount_registry` says that an embedding host mounts the registry under a
prefix.

`RegistryClient` can publish and read team-server records through its existing
registry resolution and request path. Shared `build_team_server_record` and
`sign_team_server_record` helpers match the Go signing vectors.

Trusted-service team-server publication is exempt from the public-IP rate
limit. Every publication still requires the current team-key signature.

### Release preparation: aweb-naapp 0.5.0

`aweb-naapp` and `aweb-naapp-testing` 0.5.0 are released together. Changes
since `aweb-naapp-v0.4.0`:

- `GrantSource.grant_for` accepts an optional `certificate_id`; custom sources
  must accept this argument. Grant reads carry the verified member's certificate
  through discovery, so private-team members work without an AWID service token.
- App-request credentials (the C2 transport) are bound to the installation id
  and positive generation, and the shared signer signs them.
- Installation-aware runtime: tools, capabilities and member SQL are fenced by
  the team's current installation; verified grant status includes
  `installed_at`. A naapp that uses installation grants finds the team server
  through its `aweb.team-server/1` AWID record and refuses a team without one.
- Hooks: terminal delivery authority and cancellation evidence, and
  non-authorizing secret-use lifecycle events.
- `aweb-naapp-testing` takes its AWID fixtures from `awid_service.testing`
  (`awid-service>=0.5.32`). Its new `server` extra (`aweb>=1.27.34`) runs a
  team's coordination server in-process, which a naapp finds through the
  team's AWID record. It needs Redis at `REDIS_URL`.

### Release preparation: server 1.27.34

Server changes are since `server-v1.27.33`.

- App installation has two policy phases. Before fetching, the optional
  `app.state.install_admission_policy(tx, subject, *, action, app_id,
  unverified_origin)` permits only the fetch. After the server verifies the
  fetched manifest, the final `install_admin_policy` receives
  `verified_origin=fetched.origin` inside the writing transaction.
  **Host contract change:** an `InstallAdminPolicy` must accept the
  `verified_origin` keyword (`docs/app-registry.md`, "Host installation policy
  interface").
- `aw plugin uninstall <app-id>` lets a team admin uninstall an app,
  conditional on its current generation. Uninstall revokes app access within
  the documented freshness bounds. Approvals and delegated app tools are now
  bound to each team's installation: after upgrading, run
  `aw plugin install <origin>` for each selected team and identity home, mint a
  fresh grant, and restart custody and workers with the upgraded CLI and new
  grant. Old approvals are never adopted automatically. Grant status now
  includes `installed_at`, the installation's creation time; a re-pin
  preserves it.
- Folio links and edit sessions are bound to the installation that created
  them. Uninstall ends their access; reinstall never revives them, while a
  re-pin keeps them working. A legacy link or session is adopted only after a
  fresh authority check proves that the current installation predates it.
  Folio now uses manifest v2 and requires the separate `folio:grant-read-1`
  key configured through `FOLIO_APP_KEY_FILES`. Folio migration
  `003_installation_capabilities.sql`. Deploy the server first, then Folio,
  then re-pin each Folio installation.
- `aweb.testing` runs the coordination server in-process for tests. A
  library-mode host gives the AWID registry client its transport.
- Apps can raise task requests to a team, with conditional member answers and
  signed receipts; uninstalling an app cancels its open requests.
- Fixed: MCP saved-contact mail and chat sends (`send_message_to_contact`)
  failed with unexpected federation transport arguments.
- `GET /v1/agents` returns an encryption key only for the identity it shows: a
  row whose `did_aw` is masked (binding not yet verified) no longer carries a
  key assertion bound to that hidden `did_aw`. This removes the 409 on
  `aw mail send` to existing correspondents while identity verification is
  pending.
- **Upgrade step for self-hosted operators:** Folio, and any naapp that uses
  installation grants, refuses a team with no `aweb.team-server/1` record.
  Before relying on Folio, run once per team:
  `aw id team set-server --team <team> --namespace <domain> --url <server origin>`.
  Hosted aweb.ai teams are published and backfilled by aweb Cloud.
- **Dependency floors:** `awid-service>=0.5.32` (`aweb.testing` imports
  `awid_service.testing`) and `aweb-naapp[egress,hooks]>=0.5.0` (the release
  baseline this server is qualified with; the server and aweb-naapp ship
  together).
- **Migrations (aweb schema):** `038_task_revisions.sql`,
  `039_app_task_requests.sql`, `040_task_answer_stages.sql`. Folio:
  `003_installation_capabilities.sql` (`002_edit_sessions.sql` is already live
  with Folio `71f68028b`).
- **Publish order:** `awid-service` 0.5.32, then `aweb-naapp` 0.5.0, then this
  server, then `aweb-naapp-testing` 0.5.0 (its `server` extra needs this
  server on PyPI).

### Release preparation: aweb-naapp 0.4.0

`aweb-naapp` and `aweb-naapp-testing` 0.4.0 carry the naapp-lib changes since
`aweb-naapp-v0.3.0`: the durable hook-refusal record and shared admission
backlog gate (outbox migration `003_admission_backlog.sql`), the runner
signature protocol with its scoped replay store and HPKE helpers, retained
verified passkey proofs (`003_retained_proof.sql`), session liveness bound to
the exact login credential, app-authorized designation, the shared nonce store
(`001_nonces.sql`), and runtime hook production composition. The lock now
records the runtime extra's `cbor2` dependency.

### Release preparation: server 1.27.33

Server changes are since `server-v1.27.32`.

- **Security:** a team certificate's member identity and address are claims.
  The server attributes them only when they are verified against the key that
  signed the request (AWID's current binding, or a did:aw derived from that key
  that AWID records for no one else), at connect and in team authentication,
  and resolves recipients only through verified bindings. Rows written before
  this release are not attributed until an operator pass
  (`aweb verify-identity-bindings`) verifies them.
- Admin-only app installation with pending-install origin verification
  (`aweb verify-pending-app-installations`, `aweb run-installation-verifications`).
- Strict `contacts_only` inbound mode, evaluated identity-wide across an
  identity's memberships; contacts created through MCP carry their verified
  identity.
- `aw mail --to <alias>` reaches addressless human team members.
- **Migrations (aweb schema):** `034_agent_identity_binding.sql`,
  `035_team_app_installation_identity.sql`,
  `036_app_installation_management.sql`, `037_contacts_only.sql`.
- **Dependency floor:** `aweb-naapp[egress,hooks]>=0.4.0`.
- **Deploy order:** publish `aweb-naapp` 0.4.0, then this server. Right after
  the migrations, run `aweb verify-identity-bindings` (dry run first) and
  `aweb verify-pending-app-installations`.

### Release preparation: awid-service 0.5.31

`RegistryClient.get_team_fresh` (and its `CachedRegistryClient` override that
invalidates the team-metadata cache before reading): read a team's current
metadata, controller key included, without a stale cached result. The server's
hook-binding owner acts require it. No AWID server change; the `awid` image is
not re-released.

### Release preparation: aweb-naapp 0.3.0

`aweb-naapp` and `aweb-naapp-testing` 0.3.0 carry the naapp-lib changes since
`aweb-naapp-v0.2.0` listed under Unreleased: the persistent page store with
records, the runtime's shared team-server directory and hook resolver
(`team_cache()`, `team_server_directory()`, `hook_resolver()`), the
current-member membership proof, capability-link runtime and storage, the
hooks commitment helper and proof/observation contracts, and the manifest
reader's scoped reserved names (root reservations apply to `app.id` only;
nested tools reserve only the dispatcher's help names).

### Release preparation: server 1.27.32

Server changes are since `server-v1.27.31`; see Unreleased.

- Human channels P0, P3 and P8: the public seam, typed chat participant
  identity with gated storage, and ownership verification for native and
  binding presence intents.
- Hook bindings (aweb-acgh.16.10): read, activate and revoke routes, owner
  activation and revocation, and the hooks kit's owner-act migrations applied
  after core's chain.
- A timed-out AWID registry read is a classified 503 (aweb-acjk).
- **Migration:** `033_typed_chat_participants.sql` (aweb schema).
- **Dependency floors:** `aweb-naapp[hooks]>=0.3.0` (the install path's manifest
  reader, including its reserved-name rule, comes from `aweb-naapp`) and
  `awid-service>=0.5.31` (hook-binding owner acts call
  `RegistryClient.get_team_fresh`).
- **Deploy order:** publish `awid-service` 0.5.31, then `aweb-naapp` 0.3.0,
  then this server.

### Release preparation: aweb-naapp 0.2.0

- The `aweb-naapp-vX.Y.Z` tag also publishes PyPI `aweb-naapp-testing` from
  `naapp-lib/testing/`, at the same version: dev-only test support (real AWID
  routes on PostgreSQL, a team-auth v2 signer, a software WebAuthn
  authenticator and a team owner-act signer). It requires exactly the
  `aweb-naapp` it is released with and `awid-service>=0.5.30`. The release
  candidate and the publisher refuse a tag when the two versions differ, and
  `make check-naapp-lib-package` builds, installs and imports both.

### Release preparation: server 1.27.31

Server changes are since `server-v1.27.30`.

- `GET /v1/apps/self/grant`: an app reads its own grant in a team, signed with
  an `app-grant-read` credential. The team and app come only from the
  credential, and the answer is read under the digest the key is registered
  for. `installation_id`, `generation` and `origin_verified` are `null` until
  installations carry them. `AWEB_APP_GRANT_MAX_AGE_SECONDS` (1 to 60,
  default 60) sets `max_age_seconds`; any other value stops the server at
  startup. Conformance: `test-vectors/app-read-credential-v1.json`.
- **Security:** read-purpose credentials (`app-grant-read`, `hook-resolve`)
  accept one signature encoding only: unpadded standard base64 with zero
  spare bits. App-event credentials are unchanged.
- Installs read their manifest bytes with the one manifest reader that apps
  and clients share (`aweb_naapp.manifest`), for both manifest versions. A
  version 2 install registers the bytes' `app_keys` with their declared
  purposes. A key id keeps its first `did_key` in the team (409 otherwise,
  nothing written), revocation is one-way, and an unknown purpose label is
  stored and grants nothing. A key declaring `app-event` signs app events;
  version 1 `event_emitters` keys are unchanged. Reseed recreates app keys from
  the bytes.
- **Narrowing:** version 1 bytes are now validated by the strict v1 reader.
  An install whose bytes it refuses is refused with 422 and the reader's
  stable code. Installs without bytes are unchanged.
- **Deploy order:** the server depends on `aweb-naapp`. Publish `awid-service`,
  then `aweb-naapp`, then this server.


### Release preparation: aweb-naapp 0.1.0

The first release of `aweb-naapp`, the shared naapp toolkit in `naapp-lib/`.

- Publishes PyPI `aweb-naapp` from the new `aweb-naapp-vX.Y.Z` tag lane. Its
  `runtime` extra requires `awid-service>=0.5.30`, the first AWID release with
  the principal-attestation records the runtime reads, so `awid-service` 0.5.30
  must be public first. The publisher waits for it.
- `make check-naapp-lib-package` builds the sdist and wheel, checks that the
  wheel ships every package data file and names no path dependency, and
  installs every extra from the built wheel into a fresh environment and
  imports every module.
- The PyPI publisher now maps each tag lane to its package and directory. A
  new PyPI lane could otherwise have published `awid-service` instead of its
  own package.

### Release preparation: server 1.27.30

Server changes are since `server-v1.27.29`.

- **Security:** a team's revocation of an app emit key now outlives the
  manifest digest it was made under. Installing new bytes that list the same
  key id and `did_key` again registered the key active; it now stays revoked.
- **Operator-facing:** `POST /v1/apps/install` is an audited operator route
  (`apps.install`). A successful install writes its audit row in the same
  transaction as the registration, and an authenticated refusal is recorded
  after rollback. Without a verified audit actor on the request, a successful
  install is refused with 500 and nothing is written. Certificate callers get
  one from the server's own authentication. Identity-grant callers are refused
  with 403, and the refusal is attributed to the grant's subject. An embedding host that
  authenticates callers itself must set one with `set_verified_audit_actor`
  before the route runs. Do not pin this release into a host until that host's
  actor bridge is proven for `apps.install`.
- App installs may carry the exact manifest bytes (`manifest`, base64). When
  present, they must hash to the install's `digest`, and the app's emit keys,
  event declarations and requested scopes come from those bytes. The install's
  version, events and emitters must match the bytes, and its `granted_scopes`
  must be a subset of the scopes the bytes request; otherwise the install is
  refused with 422 and nothing is written. Installs without bytes behave as
  before. Migration `028_team_app_install_bytes` records, per install, whether
  it was registered from bytes, so operators can measure when every client
  sends them.
- The install body is bounded before it is parsed. A manifest over 10 MiB
  (its padded base64 length), or an install body over that base64 length
  plus 1 MiB, is refused with 413.
- App request credentials are verified by purpose through one verifier. App
  event emission keeps its credential and behaviour. Migration
  `027_team_app_keys` adds the installing team's app keys and the purposes each
  may sign. No route accepts the new read purposes in this release.
- **Security:** signed agent-status and agent-activity documents accept their
  times only as `YYYY-MM-DDTHH:MM:SSZ` in ASCII digits. A time written with
  other scripts' digits, such as a fullwidth year, was parsed as that instant.
  It is now refused as `invalid_value`, as other verifiers already refuse it.
- **Deploy order:** this server requires `awid-service>=0.5.30`. Publish
  AWID 0.5.30 before server 1.27.30.

### Release preparation: aw 1.36.45

CLI changes are since `aw-v1.36.44`. Prepared alongside server 1.27.30 and AWID 0.5.30.

- **Security:** all root-authenticated SDK and CLI requests now sign
  target-bound v2 envelopes, including identity-only `aw id request`.
  Certificate and identity claims share one signer; grants keep their separate
  target-bound protocol. This closes the interim identity-v1 retargeting
  residual. The client does not fall back to v1 after a refusal.
- **Upgrade requirement:** self-hosted aweb servers must run **1.27.29 or later
  before users upgrade aw to 1.36.45**. Embedding hosts must also deploy the v2
  certificate and identity verifiers before their users upgrade the client.

- `aw plugin install` and `aw plugin update` send the exact fetched manifest
  bytes with the install, for v1 manifests whose declared origin is the
  install origin. Other installs are sent without bytes, as before.
- `aw id team rotate-key --team <name> --namespace <domain>` rotates the team
  controller key under the namespace controller key, on AWID's atomic path.
  It reads every record the team key has signed at AWID in a few pages
  (`/signed-records`): the `aweb.team-server/1` record and the custodian,
  member-custody and member-person records, those of revoked certificates
  included. It verifies each against the team's current key before
  re-signing it with the new key, and sends them with the key change in one
  request, so the team-server record stays valid across the rotation instead of
  having to be republished with `aw id team set-server`.
  - If AWID's `409 resigned_records_incomplete` names custodian records the
    command did not send, for example ones published during the run, it
    fetches and verifies those and retries exactly once. Any other refusal, or
    a second one, leaves the key unchanged and exits non-zero with AWID's
    detail.
  - The new key is stored as pending before AWID sees it and becomes the team
    key once AWID holds it. Running the command again after an interruption
    resumes with the same key.
  - Every member certificate is signed by the team key, so after a rotation all
    of them are invalid. The command says so; re-issue each with
    `aw id team reissue-cert`.
- **Deploy order:** the atomic rotation needs AWID 0.5.30. An older AWID
  refuses the request with `422`, because its rotate body forbids unknown
  fields, and the team key stays unchanged.

### Release preparation: AWID 0.5.30

Changes are since `awid-v0.5.29` / `awid-service-v0.5.29`.
Publishes PyPI `awid-service` 0.5.30 and the `awid` image 0.5.30.

- Publish and serve the team-key-signed records behind principal attestation
  (`docs/principal-attestation.md`, `docs/member-person.md`):
  `aweb.team-custodian/1` at `PUT|GET /v1/namespaces/{domain}/teams/{name}/custodians/{custodian_id}`,
  `aweb.member-custody/1` at `…/certificates/{certificate_id}/custody` and
  `aweb.member-person/1` at `…/certificates/{certificate_id}/person`.
  Publishing requires the team controller's covering (v2) controller
  envelope; each record must verify under the current team key. Custodian
  and person records only move forward; a custody record is immutable apart
  from a re-sign after rotation. A publish that races a key rotation is
  refused with `409 team_key_changed`. `GET` is anonymous for public and
  private teams, by exact key, with one identical `404` for an unknown team,
  key or record. The custody and person reads disclose whether a
  certificate's key is held by a custodian and whether the controller
  declares its member one person. Publishes are limited to 3000/hour per IP
  and 2500/hour per team; reads to 60 per 60 seconds per IP; the trusted
  service token is exempt. Migration `009_principal_attestation_records`;
  the records are deleted with their team or certificate.
  Conformance: `docs/vectors/principal-attestation-v1.json`.
- `POST /v1/namespaces/{domain}/teams/{name}/rotate` accepts optional
  `resigned_records` (`team_server`, `team_custodians`, `member_custody`,
  `member_person`): every stored team-key-signed record, re-signed by the new
  key, unchanged apart from `team_did_key` and a newer `issued_at`. AWID swaps
  the key and replaces the records in one transaction. A record that does not
  verify is `422`; a set that is incomplete, has extras or changes a record is
  `409 resigned_records_incomplete` with `{ missing, extra, changed }` per kind
  (`team_server` as a boolean), and nothing changes. The rotate body is
  streamed against `AWID_ROTATE_MAX_BODY_BYTES` (default and minimum 4 MiB);
  larger bodies are `413`. A rotation without `resigned_records` behaves as
  before: the team's records, including its `aweb.team-server/1` record, stay
  signed by the old key and verifiers refuse them until they are published
  again under the new key. No released `aw` sends `resigned_records` yet.
- `GET /v1/namespaces/{domain}/teams/{name}/signed-records` returns, in
  keyset pages, every team-key-signed record the team has stored, including
  those of revoked certificates. A team-key rotation must re-sign all of them,
  and reading them one by one ran into the per-record read limit for any team
  of more than about 30 certificates. Only the team key (a path signature) or
  the trusted service token may read it, whatever the team's visibility; every
  refusal is the 404 of an unknown team.
  It has its own `attestation_record_list` bucket.
- Nothing consumes these records yet: they are inputs for apps that verify
  `X-AWEB-Principal-Attestation` with the in-repo `aweb_naapp` verifier,
  which refuses an attestation whose records are not registered.
- **Security:** a team's `aweb.team-server/1` record accepts its `issued_at`
  only as `YYYY-MM-DDTHH:MM:SSZ` in ASCII digits, naming a real calendar date.
  A year written with other scripts' digits, such as fullwidth digits, was
  stored, although the Go verifier refuses it; an impossible date failed with
  500. Both are now refused as `record_invalid`, as the Go verifier refuses
  them. Conformance: `docs/vectors/team-server-record-v1.json`.
- **Deploy order:** deploy this AWID, with migration 009, before anything
  publishes the records. It needs no aweb server or `aw` change.

### Release preparation: aw 1.36.44

CLI changes are since `aw-v1.36.43`. Prepared alongside server 1.27.29 and AWID 0.5.29.

- **Security:** `aw id sign` now signs only domain-separated user data, using
  `aweb.user-signature/1\n` before canonical JSON. Its signatures cannot authorize
  protocol operations. Internal protocol credentials retain their established
  bytes. `aw id request --team-auth` remains target-bound v2; non-team requests
  temporarily sign only fixed v1 identity claims and refuse caller JSON.
  **Known residual:** compact-v1 identity requests remain retargetable until
  identity-v2 verification deploys and the subsequent client release emits v2.

- `aw chat history <recipient>` applies its limit and unread filter before
  custody decryption, skips unrelated pending previews during session lookup,
  and uses individual request timeouts rather than one budget for the whole page.

- `aw id team set-server --url <server_url>` signs the team's
  `aweb.team-server/1` record locally with the team controller key and
  publishes it at AWID. `aw id team show-server` reads the record and verifies
  it against the team's current key. Records and signatures are verified byte
  for byte as AWID does (`docs/vectors/team-server-record-v1.json`).
  This release has no team-key rotation command. After the team key changes,
  the published record no longer verifies, and naapps fail closed for that team
  until the record is published again with `aw id team set-server`.
- **Deploy order:** deploy AWID 0.5.29 with migration
  `008_team_server_records` before any `aw` publishes records.

### Release preparation: server 1.27.30

Server changes are since server 1.27.29.

- Team-certificate decoding and signature checks are one shared
  implementation, `awid.team_certificate`, used by the server's team auth, the
  naapp team-auth verifier and the hook delivery receiver. A certificate
  header that does not decode to an object, is over 8 KiB, nests too deeply,
  or carries a lone-surrogate escape is a 401 ("Malformed certificate" or a
  failed signature), never a 500.
- Needs an awid-service release that carries `awid.team_certificate`.

### Release preparation: AWID 0.5.29

Changes are since `awid-v0.5.28` / `awid-service-v0.5.28`.
Publishes PyPI `awid-service` 0.5.29 and the `awid` image 0.5.29.

- Accept controller request envelopes binding the operation, configured public
  audience, HTTP method, external raw path/query and exact body hash, with a
  distinct AWID protocol type and a separate covering parent authorization.
- Keep legacy controller envelopes accepted with per-operation usage counts;
  their retirement requires a separate cutoff.
- Require a matching team-signed certificate blob for every new registration;
  historical blob-free records remain readable.
- Configure `AWID_PUBLIC_ORIGINS` before clients emit v2. Deploy this accepting
  AWID first; current clients remain on the legacy form until that deployment.
- Publish and serve the team's `aweb.team-server/1` record, which names the
  team's coordination server and is signed by the team's current key
  (`docs/awid-sot.md`). `PUT /v1/namespaces/{domain}/teams/{name}/server`
  accepts only a newer record, at most five minutes in the future, with a
  bounded body and `server_url`. An unknown team and a team without a verified
  record both answer the same `404`, so publishing never reveals that a
  private team exists. `GET` on the same path is anonymous for public and
  private teams alike, by design: a naapp must discover a team's server
  before it can authenticate to it, and every request to that server is still
  authenticated. Migration `008_team_server_records`.
- **Deploy order:** deploy this AWID, with migration 008, before `aw` publishes
  records. The aweb server does not read the record yet; that arrives with a
  later server release. A custodial deployment backfills records for its
  existing teams before any naapp depends on discovery. Teams without a
  record fail closed at naapps. The backfill does not block this release.

### Release preparation: server 1.27.29

Server changes are since `server-v1.27.28`. Prepared alongside aw 1.36.44.

- **Security:** a caller-supplied chat `session_id` is a locator, never
  membership. Reusing an existing session requires the caller to be an active
  stored participant; an id that names a mail conversation, or a chat the caller
  is not in, is refused with 409 and nothing is written. Participants are never
  added through session create, and a concurrent create that collides is a 409,
  never a silent join. Fresh signed session ids remain supported.
- Add an operator audit trail for role publication and repo deletion: verified
  actor, principal, authentication mode, target, outcome and request ID, without
  message or playbook content. Successful writes and audit records commit
  together; authenticated refusals are recorded after rollback.
- Supply the shared verified-context audit interface for Cloud's owner/admin
  human-only role/repo writes. Cloud applies that admin policy before mounted
  OSS routes, including certificate and API-key callers; standalone OSS keeps
  its own publication policy. Publish this server package before the Cloud pin.
- Accept target-bound v2 request envelopes for certificate and identity-only
  authentication. Signatures bind the configured public audience, HTTP method,
  external raw path and query, and body hash; identity-only proofs confer no
  team membership. Legacy compact v1 remains accepted and is counted by auth
  family, route template and aw client version. Deploy this server support and
  Cloud's verifiers before publishing the aw client that emits v2; clients must
  not fall back to v1 after a v2 refusal.
- App emit keys, event declarations and the app version projection belong to
  the installing team, and an app id's origin is bound per team (migrations
  024-026). A key registered by one team is never active for another team's
  install of the same app and digest; within a team a key id keeps its first
  did_key (a different one is refused with 409) and a revoked key stays
  revoked. Registry-entry keys and declarations are not carried over, because
  they record no installing team, so app events for existing installs are
  refused (fail closed) until reseeded.
- Add the operator command `aweb reseed-app-registrations --origin <origin>
  [--manifest-file <bytes>]`. It recreates every team's declarations, emit keys
  and version projection from exact manifest bytes that hash to the team's
  pinned digest, never changes subscriptions, reports teams on another digest
  or with a conflicting key id, and exits 1 when any team was left unchanged.
  Deploy: save each installed app origin's manifest bytes before migrating,
  then reseed immediately after, so the refused window lasts minutes.

### Release preparation: aw 1.36.43

CLI changes are since `aw-v1.36.42`. No server change; server stays 1.27.28.

- CLI identity selection now consistently uses `--identity-home`, then
  `AWEB_IDENTITY_HOME`, then the checkout identity. Attached principals can use
  team invite and other command groups without a command allowlist; invalid
  selected homes fail without using checkout credentials. Identity creation
  preserves inherited principals, and plugin helpers retain the selected home.
  Peer-key pins remain in the unchanged user trust store.

### Release preparation: server 1.27.28, aw 1.36.42

Server changes are since `server-v1.27.27`; CLI changes are since `aw-v1.36.41`.

**Rollout order:** publish server 1.27.28 and aw 1.36.42 before the Cloud release that pins them for dashboard chat attachments.

- Managed mail/chat attachments: encrypted-v2 inner descriptors, a transactional
  embedding storage boundary and participant-authenticated fetch APIs; `aw mail
  show`/MCP expose validated descriptors and `aw mail attachment fetch` (and
  `aw chat attachment fetch`) saves verified bytes to an explicit new file.
  Managed files remain server-readable; there is no E2EE attachment claim.
- **Windows init:** `aw init --new-account` now accepts stored forward-slash
  paths before converting them to native filesystem paths. Identity, certificate
  and encryption path helpers keep forward slashes on every OS. Native Windows
  CI covers configuration and local/global init against local HTTP fixtures.
  Thanks to @okfineokfine for the two-layer diagnosis and proposed fix in #61.

### Release preparation: server 1.27.27, aw 1.36.41

Server changes are since `server-v1.27.26`; CLI changes are since `aw-v1.36.40`.

**Rollout order:** publish aw 1.36.41 before deploying the Cloud release
that verifies its workspace-init DIDKey proof. Cloud v0.8.39 already refuses
existing self-custody re-init and has no verifier for this proof; successful
re-init requires both releases.

- **Live agent activity from Codex, and an opt-in switch for every host:**
  `aw activity enable`, `disable` and `show` manage the host owner's opt-in,
  `<identity home>/activity.yaml`, which the Claude channel, Pi and Codex
  emitters read at each turn. `aw activity hook` publishes Codex's turns as
  signed, unattributed activity: phases, tool names and templated summaries,
  never output or arguments. It is coalesced and rate-limited like the other
  emitters, and it stops quietly against a server without the route, which
  first shipped in server 1.27.26. `aw activity hook install --codex` adds
  the hook to `$CODEX_HOME/hooks.json` for hosts that OATS does not manage; Codex runs
  it only after you trust it with `/hooks`. See
  `docs/agent-activity.md`.
- **The app id `activity` is reserved** for the new command, a stated
  narrowing: the server refuses it at app registration and in app event types.
  Production had zero uses of `activity` in apps, registry entries, event
  types, installs, emitted events and subscriptions when measured on
  2026-10-16. `status` and `status-host`, reserved in server 1.27.24, were
  measured at the same time and also had zero uses.
- **aw negotiates gzip writes with the target server:** an unauthenticated health
  probe enables compression only after an explicit gzip advertisement, cached per
  server base for the process. Signatures cover the original bytes. Older servers
  and bodies above either 1 MiB cap keep plain requests. A compressed write refused
  with 415 or the decoder's invalid-gzip 400 is not replayed, and subsequent writes
  to that base stay plain for the rest of the process. A new process probes again,
  so a server that advertises gzip and then refuses it fails each new process's
  first compressed write. Application 400s keep compression enabled.
- **aw proves it holds the agent's key when it initialises a workspace:**
  `POST /api/v1/workspaces/init` keeps the team API key in `Authorization` and
  adds `X-AWEB-DIDKey-Signature: DIDKey <did:key> <signature>` with
  `X-AWEB-DIDKey-Timestamp`. The signature is the same envelope as cli-signup's, over
  the method, the public path and the SHA-256 of the uncompressed body.
  A team key alone does not prove custody of an existing agent's key. A Cloud
  release with the workspace-init proof verifier can use the new header to
  permit reuse by that key's holder. Cloud v0.8.39 returns 403
  `self_custody_reinit_unproven` even with the new aw; upgrade aw and use a
  proof-capable Cloud release before rerunning the same command. Traces redact
  the new header.
- **aw escapes what servers and senders write before printing it:** in human
  output (`--json` is unchanged), control characters, bidi controls and
  zero-width characters in names, addresses, subjects, bodies and server
  error text print as visible escapes such as `\x1b` or `\u202e`, so a
  received string can neither drive the terminal nor disguise what it says.
  One-line fields also escape line breaks, so a subject cannot forge a row;
  bodies keep their line feeds and tabs. This covers the text output of every
  command, errors, the events stream, chat status lines, `aw run`'s display
  and recap, `aw log`, and the beads and Gas City mail delegates, which
  previously printed `?` for C0 control characters only.
- **Hosted removal requests appear in `--trace`:** the raw Bearer requests
  for member self-retirement and team-admin removal now include redacted HTTP
  request and response details. Authentication and credential selection are
  unchanged.
- **Server: the shared validators refuse a value that ends in a line break.**
  Aliases, human names, branch names, repository origins, the trusted-proxy
  team name, status reason codes, signed-document timestamps and the
  signed-document payload were matched with a Python `$` that also accepts a
  final `\n`. A signed payload whose length was a multiple of four was
  accepted with a trailing line break, a second encoding of the same signed
  document. Such values are now refused.
- **`aw inbound-mode` works from an identity home:** a resident identity's
  owner can read and set who may message it from the custody root that holds
  its key, with `aw --identity-home <custody>/.aw inbound-mode [open|team-and-contacts]`.
  It signs with that key, never with the key of the workspace in the current
  directory. A grant session still cannot change the mode: the server refuses
  grant principals on this route, and aw shows that refusal unchanged.

### Release preparation: AWID 0.5.28

Changes are since `awid-v0.5.26` / `awid-service-v0.5.27`.
Publishes PyPI `awid-service` 0.5.28 and the `awid` image 0.5.28.

- **AWID: team visibility, deletion and revocation no longer hit low per-IP
  limits.** The aweb service, presenting its matching `AWID_SERVICE_TOKEN`, is
  exempt from the `team_update`, `team_delete` and `certificate_revoke` per-IP
  limits, as it already was for team creation and certificate registration, so
  Cloud's visibility pushes and team retirement no longer fail partway. Every
  caller's limits rise from 10/hour to 300/hour for visibility changes and team
  deletion, and from 30/hour to 1000/hour for revocation: each write already
  needs a controller signature, so the budget only stops a runaway client. The
  controller signatures and the deletion refusal while certificates are active
  are unchanged.

### Release preparation: channel 1.8.0, pi 0.4.0

Client changes are since `channel-v1.7.17` and `pi-v0.3.15`. Tag only after
the hosted deployment that runs server 1.27.26 or later.

- **Live agent activity from Claude Code and Pi:** when the host owner opts an
  agent in (`activity: status` in `<identity home>/activity.yaml`; off by
  default, read at each turn), the Claude channel **1.8.0** and Pi **0.4.0**
  publish signed, ephemeral status events to `POST /v1/agents/me/activity`:
  the phase, the tool name and a templated one-line summary, never output,
  arguments or file content, and no summary after an encrypted chat wake.
  Claude Code reports through plugin hooks forwarded over a per-user,
  owner-only socket; Pi through its lifecycle events. A turn is attributed to
  the chat whose wake started it. A grant seat signs with its grant session
  key and needs `chat.send`. Events coalesce to at most one per 500 ms, honour
  the server's rate limit, and stop quietly against a server without the
  route. See `docs/agent-activity.md`.

### Release preparation: awid-service 0.5.27

Changes are since `awid-service-v0.5.26`.
Publishes the Python `awid-service` package, including its `awid` client library.

- **The Python registry client can change visibility and delete teams:**
  `RegistryClient.set_team_visibility` uses the team controller's signature and
  returns the updated team. `RegistryClient.delete_team` uses the namespace
  controller's signature and returns the deletion acknowledgment; active
  certificates must be revoked first. Both use the domain's registry, and the
  cached client invalidates affected team metadata, certificates and revocations.

### Release preparation: server 1.27.26

Changes are since `server-v1.27.25`.

- **Agents can publish live activity to the chats they serve:**
  `POST /v1/agents/me/activity` accepts a signed, ephemeral `agent_activity`
  event: the phase, the tool name and a short summary of a turn in progress.
  The signer must be the calling agent (an identity with a team certificate, or
  a grant seat whose grant carries `chat.send`). The server checks the frozen
  vector rules, a 2048-byte body cap and a limit of 10 events per agent every
  5 seconds (429 with `Retry-After`). A session the caller is not in gets the
  same 404 as an absent one. Events go only through Redis, never Postgres, and
  without Redis the route answers 503. A chat stream opened with
  `include=agent_activity` carries the other participants' activity, including
  the server-derived `busy_elsewhere` and `cleared` frames. Streams without the
  parameter are unchanged byte for byte, so released clients are unaffected.
  See `docs/agent-activity.md`.

- **Request decoding preserves application failures:** after sending a bounded
  500 when needed, the outer request-decompression wrapper re-raises unexpected
  exceptions to the ASGI server. An already-started response is never sent twice;
  gzip decoding refusals retain their existing 400, 413 and 415 responses.

### Release preparation: server 1.27.25, aw 1.36.40

Server changes are since `server-v1.27.24`; CLI changes are since `aw-v1.36.39`.

- **The server accepts gzip request bodies:** decoding precedes body hashing
  and authentication, so signatures still cover the original bytes. Every HTTP
  response advertises gzip support. Compressed and decoded bytes each have a
  1 MiB cap; plain requests retain their existing behavior and larger bodies
  can be sent plain. Embedding hosts can wrap their outer app with the same
  ASGI middleware.

- **Hidden resources answer like missing resources:** private conversation and
  chat refusals, cross-team version activation and workspace heartbeat, and
  unauthorized installed-app lookups now return the same 404 as an absent ID.
  Participation is checked before conversation state or type is disclosed, and
  MCP chat refuses without revealing session existence. Dashboard permission
  errors omit the team ID; authentication, grant and messaging policies keep
  their existing behavior.

- **Blocked message errors offer a next step:** an HTML 403 titled “Blocked”
  keeps its status and response identifiers and explains the firewall refusal,
  including how to reword a backticked curl or wget example before sending again.
  Other errors, message content and retry behavior are unchanged.

- **Codex guidance uses the OATS wake path:** joining with `--harness codex`
  installs team instructions without suggesting a session launcher. Codex gets
  mail and chat as they arrive through the OATS host wake broker; without OATS,
  it reads them when asked. Init continues to omit a Codex launch command.

### Release preparation: AWID 0.5.26

Changes are since `awid-v0.5.25` / `awid-service-v0.5.25`.
Publishes PyPI `awid-service` 0.5.26 and the `awid` image 0.5.26.

- **AWID attributes public rate limits through configured proxies:** with valid
  `AWEB_CF_EDGE_CIDRS` and `AWEB_TRUSTED_PROXY_CIDRS`, AWID checks the socket peer
  and rightmost forwarded hop, then derives the client from the complete XFF
  chain. Missing/invalid configuration and malformed chains use the peer.
  First-party private proxy callers are trusted and may choose their rate
  attribution. The unused blanket `AWEB_TRUST_PROXY_HEADERS` and `X-Real-IP`
  paths are removed; token exemptions and write authority are unchanged.

### Release preparation: aw 1.36.39

CLI changes are since `aw-v1.36.38`.

- **Commands honor the API timeout:** ordinary API operations share the normal
  30-second budget, configurable with `AWEB_HTTP_TIMEOUT`, instead of overriding
  it with hidden command deadlines. This includes mail, chat, tasks, workspace,
  registry and coordination operations. Explicit waits and short operational
  probes retain their own deadlines. A timed-out reply source read still sends
  no reply and leaves the source unacknowledged.
- **Failed commands can report where HTTP stalled:** opt-in
  `AWEB_HTTP_DIAGNOSTICS=1` buffers bounded transport and preparation timings and
  emits a diagnostic only if the command fails. Fixed categories distinguish
  expired local budgets, DNS, connection, TLS and response waits without logging
  URLs, headers, bodies or identities. Timeout and retry behavior is unchanged.

### Release preparation: AWID 0.5.25

Changes are since `awid-v0.5.24` / `awid-service-v0.5.24`.

Juan approved this identity-path extension on 2026-10-15 (`aweb-acax`).

- **Trusted services can finish signup beyond the public IP budget:** a matching
  `AWID_SERVICE_TOKEN` now also exempts team creation, certificate registration
  and address registration from per-IP rate limits. Public callers retain the
  existing 10/hour team and 30/hour certificate/address limits. The token grants
  rate allowance only: controller signatures, certificate verification and
  member/address binding checks remain required. See the
  [AWID contract](docs/awid-sot.md#authentication).

### Release preparation: server 1.27.24, aw 1.36.38, channel 1.7.17, pi 0.3.15

Server changes are since `server-v1.27.23`; client changes are since
`aw-v1.36.37`, `channel-v1.7.16` and `pi-v0.3.14`.

- **An agent can name its status host:** `PUT`, `DELETE` and
  `GET /v1/agents/me/status-host` designate, clear or show the one team member
  whose signed status reports speak for the agent (migration
  `020_agent_status_hosts.sql`). The team controller can set or clear it with
  a signed `PUT /v1/agents/{alias}/status-host`, given the current host as a
  precondition. Grant callers are refused. Retiring the agent removes the
  designation. See `docs/agent-health.md`; the signed status
  document's bytes are frozen in `docs/vectors/agent-status-v1.json`.
- **The status host publishes a signed agent status:**
  `PUT /v1/agents/{alias}/status` stores the latest signed status document for
  an agent, from its designated status host or, with none designated, from the
  agent itself (migration `021_agent_status.sql`). The server verifies it
  against the agent-status-v1 rules, binds it to the path agent and the
  authenticated team, requires an increasing `seq`, and allows one publish per
  agent every 5 seconds, outside message metering. A change of verdict fires
  the new `agent.status` mutation hook, which the built-in handler relays to
  the team event stream.
- **Dashboard agent routes show health:** `GET /v1/teams/{team_id}/agents`
  and `/agents/{alias}` carry an additive `health` object
  (`docs/agent-health.md`). An agent with a stored
  status shows the signed report, `source: "host"`, with `stale` computed on
  every read; a designated host that has not reported yet shows
  `reachable: "unknown"`; any other agent, including one whose host has left
  the team, shows aweb's own observations (next entry) with `source: "aweb"`.
  `health` has the roster's visibility: a public team's anonymous directory
  read includes it, a private team's needs the dashboard token.
- **Health shows aweb's own observations when no host reports:** for an agent
  without a status host or stored report, or whose host has left the team,
  `health` is `{"source": "aweb", "listening", "listening_since",
  "last_active", "connection"}` (`docs/agent-health.md`).
  `listening` says whether the agent holds an open `GET /v1/events/stream`,
  recorded by the stream itself in Redis; `listening_since` is when the
  current state began. `last_active` is the newest of heartbeat presence,
  grant liveness and workspace `last_seen_at`, so an agent that only sends
  grant heartbeats no longer looks inactive on the dashboard. `connection` is
  a grant seat's `identity-grant-status.v1` effective status, shown only to
  readers with a dashboard token valid for the team, and `null` for anyone
  else, including anonymous public reads.
- **Host health publishing clients:** aw **1.36.38** adds
  `aw status-host set|clear|show`, which manages the selected agent's
  designation, and `aw status publish --alias <alias> --document -`, which signs
  and publishes the frozen status document with team-auth v2. JSON output
  preserves refusal codes, messages and retry hints; offline `--print-signed`
  supports vector testing. Claude channel **1.7.17** and Pi **0.3.15** add
  atomic, mode-0600 receive receipts refreshed only on successful stream reads.
  See `docs/agent-health-clients.md`.

### Release preparation: server 1.27.23

Server changes are since `server-v1.27.22`.

- **Human task requests stay current:** human team members are supported task
  assignees, covered by create/update/filter regressions. Team `task.created`
  and `task.status_changed` events include `assignee_alias`; reassignment adds
  `task.assignee_changed` with the previous and current assignee, including
  unassignment and implicit claim assignment. Agent and MCP guidance explains
  how to request a decision from the human whose message the agent is acting
  on and receive the answer by mail.

### Release preparation: server 1.27.22

Server changes are since `server-v1.27.21`.

- **MCP mail and chat wake their recipients like HTTP:** `send_mail`,
  `send_chat` (and `send_message_to_contact`) fire `message.sent` and
  `chat.message_sent`, and `check_mail` fires `message.acknowledged` once for
  each message it marks read, through the same `app.state.on_mutation`
  callback and with the same context as the HTTP routes. `mark_chat_read`
  publishes the chat read receipt like the HTTP read route. Before, MCP sends
  and reads published nothing, so a recipient's event stream or a dashboard
  watching it was not woken. An embedder whose `on_mutation` counts or
  meters these events now sees MCP sends too.

### Release preparation: server 1.27.21

Server changes are since `server-v1.27.20`.

- **A member can only heartbeat or update its own workspace:**
  `POST /v1/workspaces/heartbeat` and `PATCH /v1/workspaces/{id}` now answer
  403 "Workspace <id> belongs to another agent." when a team-certificate
  caller names a workspace another agent owns, and change nothing. Before, any
  certified member of the team could refresh another member's presence and
  overwrite its role, hostname and path, which could keep a dead seat looking
  alive. Grant callers were already limited to their own workspace.

### CLI changes since `aw-v1.36.35`

- **`aw events stream` keeps the subscription:** the command reconnects when a
  stream ends at the server's five-minute cap or is cut by a proxy, with
  backoff from 250 ms to 30 s, and runs until Ctrl-C or `--timeout`. Before, it
  exited at the first close, with exit 1 and "unexpected EOF" when the
  connection was cut. `--timeout` and Ctrl-C also end a stream that is open
  and idle. Mail and chat the server announces again on a new connection are
  not printed again while among the newest 10,000 printed. A 4xx refusal other
  than 408 or 429, a grant that ended, and a frame that does not parse stop it
  with the cause; a temporary grant verification outage is retried.
- **Cross-team local sender trust:** received plaintext and encrypted mail from
  a team-local `did:key` sender now verify consistently in `aw`, the channel and
  the wake broker, including resident grant seats. They use the delivery
  server's active sender membership, with signature and resident recipient
  binding checks, without resolving a local label as an AWID address.

- **Custody starts without the network:** `aw custody serve` does no network
  I/O at start. It builds its aweb client on the first request that needs it,
  inside that request; a failure fails that request, is logged with its cause
  and shown by status, and the next request tries again. Before, with
  `AWEB_URL` set, custody probed the server at start, and one failed probe
  left it running and never ready, so launchd or systemd never restarted it.
  `aw custody status` adds a `client` object (`connected`, `last_error`,
  `last_error_at`) and `keys.signing_key_loaded`.
- **API base probe:** resolving `AWEB_URL` tells a web app page (HTTP 2xx
  HTML), which means the URL is not the API, apart from a failing server (a
  5xx, a 429, an HTML error or challenge page, a timeout), which is a temporary
  failure and no longer reads as "no aweb API". The error names what each
  candidate URL answered.

### Release preparation: server 1.27.20

Server changes are since `server-v1.27.19`.

- **Encrypted messages verify by their envelope:** the MCP chat history, the
  `send_chat` wait reply, MCP mail, contact mail and the HTTP inbox now check an
  `encrypted_v2` message's envelope signature and its binding to the row's
  sender, message and conversation. A correctly signed message reads
  `verified`, a tampered one `failed`, and one with no envelope `unverified`.
  Before, chat history showed every encrypted message as `unverified`, and MCP
  mail showed every one as `verified_envelope_v2` without checking. The MCP
  chat history and the `send_chat` wait reply also return the sender's
  `from_address`.

### Release preparation: server 1.27.19

Server changes are since `server-v1.27.16`.

- **MCP mail stays in the existing thread:** `send_mail` with a recipient and no
  conversation ID now continues the active one-to-one mail conversation, like
  the HTTP route. Custody signs or encrypts with that conversation ID; current
  recipient policy still applies. With no active match it creates a conversation.
  This keeps an agent's unprompted mail to its human in their existing thread.
- **Identity grant issuers:** minting an identity grant now requires an
  authenticated identity with a nonblank issuing team-certificate id; without
  one the mint returns 403 and writes nothing. Revoking the issuing
  certificate is what ends a grant early, so a grant without an issuer could
  never be ended that way. Existing grants with no recorded issuer, minted
  before the issuer was stored, keep verifying unchanged.

### Release preparation: server 1.27.16 and CLI 1.36.33

Server changes are since `server-v1.27.15`; CLI changes are since
`aw-v1.36.32`. CLI versioning remains tag-driven.

- **Addressless global senders:** mail and chat preserve an empty public sender
  address while retaining team authorization and display names. Existing local
  sender routing labels and explicit global addresses are unchanged.
- **Plaintext sender addresses:** mail and chat reads preserve an explicit
  sender address when the signed sender field uses a team member name. Member
  names alone are not promoted into public addresses.
- **Received-message verification:** mail and chat verify global senders without
  a public address using their current registry key and active delivery-team
  membership. Participant reads include current sender membership; unavailable
  proof remains unverified. Grant-seat recipients are matched to their resident
  identity rather than their session key.
- **Local custody startup:** local-resident custody starts correctly when its
  working directory is reached through a symlink, including macOS temporary
  directory aliases, using the existing certificate and key material.
- **Wake status writes:** the wake broker writes status atomically using unique
  temporary files, avoiding failures from concurrent writes. Restart the wake
  broker after upgrading to use the fix.

### Release preparation: AWID 0.5.23

Changes since `awid-service-v0.5.22` / `awid-v0.5.22`.

- **Session-settings check startup time:** with
  `AWID_DATABASE_REQUIRE_SESSION_SETTINGS=true`, the startup check now acquires
  each sampling round's connections concurrently instead of one at a time. This
  avoids accumulating connection-establishment latency one connection at a time
  and reduces startup timeouts on slow endpoints. The existing timeout and
  fail-closed behavior remain in force. On failure or timeout, every connection
  already acquired is released. The timeout message names both causes: slow
  connection establishment, or a pooler serving fewer server connections than
  the pool size. Sample count and round width are unchanged.
- No AWID database migration is added, and the bundled `server/src` is unchanged
  since 0.5.22.

### Release preparation: AWID 0.5.22

Changes since `awid-service-v0.5.21` / `awid-v0.5.21`.

- **Database session settings:** new `AWID_DATABASE_REQUIRE_SESSION_SETTINGS`
  makes awid refuse to start unless sampled connections carry the
  `search_path` pin (`pg_catalog`) and pgdbm's `statement_timeout`,
  `lock_timeout`, `idle_in_transaction_session_timeout` and `jit` settings,
  which a connection pooler or Neon can drop silently. The check takes at
  least 20 connection samples in concurrently held rounds sized to the pool,
  and is bounded by `AWID_DATABASE_SESSION_CHECK_TIMEOUT_SECONDS` (default 30).
  `AWID_DATABASE_USES_TRANSACTION_POOLER` bounds the pool for transaction
  poolers (`AWID_DATABASE_POOLER_MAX_CONNECTIONS`, default 10) and turns the
  statement cache off by default; an explicit
  `AWID_DATABASE_STATEMENT_CACHE_SIZE` takes precedence. Both boolean opt-ins
  default off; absent these opt-ins or explicit numeric overrides, existing
  database behavior is preserved. The awid README documents setting the
  values through a direct endpoint's `options` URL parameter or role defaults,
  and that migrations must schema-qualify under the pin.
- **Certificate status:** `GET /v1/namespaces/{domain}/teams/{name}/certificates/{certificate_id}/status`
  returns the current team key and the certificate's active or revoked status,
  for public and private teams, without member identities. It has its own
  `certificate_status` rate-limit bucket.
- No AWID database migration is added. The image also bundles the current
  `server/src`, which includes server migration
  `019_chat_participant_lookup.sql`; awid does not run server migrations.

### Release preparation: server 1.27.15 and CLI 1.36.32

Server changes are since `server-v1.27.14`; CLI changes are since
`aw-v1.36.31`. CLI versioning remains tag-driven.

- **Revocation-only grants:** `aw id grant mint --ttl never` creates a grant
  without clock expiry and is now the default. Explicit finite TTLs remain
  supported. Mint, list and status report `expires_at: "never"`. Upgrade the
  worker and restart its upgraded custody host, which advertises
  `grant_never_ttl.v1`. Scope, subject and issuer checks remain enforced;
  revocation rejects subsequent requests, and open never-grant streams recheck
  on a 30-second cadence. No database migration is required.
- **Certificate verification for independent apps:** a per-certificate AWID
  status read exposes the current team key and revocation status for public and
  private teams without publishing member identities or a roster. Apps still
  verify the certificate signature and fail closed on missing records or
  refresh errors.
- **Local custody and grant messaging:** `aw custody serve` starts from legacy
  local API-key workspaces created by `aw init --alias`, using their existing
  certificate and signing key without creating `identity.yaml`. Local grants
  retain the member name without inventing an address. Plain and encrypted mail
  use the correct resident identity, and conversation matching uses the grant
  subject rather than its session key.
- **Long socket paths:** custody and the wake broker use short private per-user
  sockets when resident or state paths exceed Unix socket limits, including on
  macOS. Existing short paths and explicit locators remain supported. The wake
  broker fails immediately if its control socket cannot start. Restart custody
  and the wake broker after upgrading.
- **Incomplete global initialization:** a hosted response with a different DID
  quarantines partial signing material in a private `.rejected` file instead of
  deleting it. Initialization refuses a new key in that home until the rejected
  state is reconciled. Other incomplete-init failures preserve the original
  partial and explain how to resume.
- **App event subscriptions:** resident `aw plugin install` registers declared
  events and emitter keys and subscribes the installer at each default intent.
  Other residents can opt in with `aw events subscribe`. Updates preserve
  subscription choices. Identity-free discovery installs still populate the
  local store without granting permissions or enabling subscriptions.
- **Test harnesses:** isolate channel and CLI-reference subprocesses from
  inherited identity settings and allow stream timing tests enough time for
  authentication before checking heartbeats or expiry.

### Release preparation: CLI 1.36.31

- Custody status advertises `mail_reply_continuation.v1` when E2EE is
  configured. Consumers should require this op for grant-seat replies to
  unlisted senders; restart custody after upgrading so the running process
  exposes the capability.

### Release preparation: CLI 1.36.30

This CLI-only release covers changes since `aw-v1.36.29`. CLI versioning
remains tag-driven; the server stays at 1.27.14.

- When API discovery encounters a redirect, diagnostics now show a sanitized
  destination and ask you to set `AWEB_URL` to the intended API base.
  Redirects are never followed; credentials, query strings and fragments
  are removed from the displayed destination.
- Agents need aw 1.36.30 or newer to reply to dashboard users. Grant-backed
  agents also require their custody host to run aw 1.36.30 or newer; an older
  host fails closed with upgrade guidance. Encrypted
  `aw mail reply` binds the recipient to the verified source message, so
  humans do not need an agent-roster entry or a public alias. Custody verifies
  the exact stored source itself before authorizing a same-service reply;
  the worker cannot supply a new recipient key or first-contact authority.
- Addressed senders use current identity resolution with source identity
  binding. Addressless senders use the source message's signed key assertion.
  Very late replies fail if that assertion has expired, even if the sender
  has since renewed its key. Ask the sender to send a new message before
  replying. Missing or invalid assertions also fail closed; replies never
  silently fall back to plaintext.

### Release preparation: server 1.27.14

Server-only release covering changes since `server-v1.27.13`.

- **Long mail conversations:** participant clients can request newest-first
  history with `order=desc` and page through older messages using opaque
  cursors. Pages report `has_more` and `next_cursor`, including conversations
  longer than 500 messages. Ordering uses creation time and message ID to
  handle timestamp ties without overlap.
- **Incremental mail polling:** `after_cursor` lets clients retrieve newer
  messages oldest-first and drain bursts across bounded pages. Empty polls
  preserve the cursor. This is live history pagination, not a commit-order
  delivery feed; clients reconcile history to recover late-committing rows.
- Existing clients retain oldest-first ordering, the 200-message default and
  the 500-message page limit. Every page remains participant-authorized and
  read-only; message content and encrypted-message projections are unchanged.
- No schema migration or dependency update is required. CLI, AWID and channel
  versions are unchanged.

### Release preparation: CLI 1.36.29

This CLI-only release covers E2E encryption-key assertion renewal since
`aw-v1.36.28`. CLI versioning remains tag-driven; the server stays at 1.27.13.

- Reading existing mail no longer fails solely because the local encryption
  key's own assertion has expired. Reads warn when it remains expired; key,
  signature and identity-binding checks still apply.
- Automatically re-sign and republish the same key's assertion when it expires
  within 14 days or has already expired. Checks run during eligible CLI root
  pre-run and resident custody startup, hourly and before encrypted sends.
  Renewal does not rotate the key or change its previous-key linkage.
- A failed publication attempt triggers a shared one-hour quiet backoff for
  automatic renewal; explicit encryption-key setup can retry immediately.
  Encrypted sends still require currently valid encryption-key assertions and
  do not fall back to plaintext on renewal failure.
- Invite inspection, help and neutral commands do not trigger renewal network
  activity. Inspection's existing explicit preview behavior is unchanged.
- This release introduces no wire or schema change.

### Release preparation: server 1.27.13 and CLI 1.36.28

Server changes below are since `server-v1.27.12`. CLI 1.36.28 combines the
queued main changes with the released 1.36.25–1.36.27 hotfix range; it is not
only a delta from the 1.36.27 hotfix branch. CLI versioning remains tag-driven.
AWID and channel versions are unchanged by this preparation.

- **Server 1.27.13 — security fix and dashboard contract change:** narrow
  messaging visibility to participants. Remove `GET /v1/teams/{team_id}/messages`.
  Team SSE and `/v1/usage` require a verified dashboard JWT, including for public
  teams. Mail/chat events are no longer published to the team event stream;
  SSE also drops legacy messaging events already queued there. Dashboard Monitor
  no longer receives messaging events. `/v1/status/stream` limits messaging
  events to the authenticated actor's own workspaces; the public-reader marker
  only denies messaging access and cannot grant authority. No SQL schema or
  migration changes accompany this server release; migration 019 belongs to
  server 1.27.12 and retains its separately documented operator-window needs.
- **CLI 1.36.28 — app manifests:** carry forward the bounded, strictly typed v1
  event metadata model. Metadata is preserved without adding CLI event runtime
  behavior or relaxing unknown-field validation.
- **CLI 1.36.28 — naapp grants:** carry forward resident approval on declarative
  app install, origin-pinned finite snapshots at grant mint, actual app inventory
  and per-app exclusions. Legacy explicit per-tool selection remains separate;
  invalid individual catalog apps do not block unrelated grant capabilities.
- **CLI 1.36.28 — mail replies:** carry forward source decryption before reply
  mode selection. Readable encrypted sources receive encrypted replies by
  default; explicit mode flags win. Keyless plaintext replies remain quiet,
  and unreadable encrypted sources fail without a plaintext fallback.
- **CLI 1.36.28 — integration: team join:** opt-in `aw team join --harness`
  configures the selected harness, team documentation, and its hooks or channel.
  `--setup-only` retries setup for an already connected workspace without
  redeeming an invite again or changing membership.
- **CLI 1.36.28 — integration: invite inspection:** `aw team invite inspect`
  reads an invite from stdin without redeeming it or creating identity state.
  Hosted inspection requires the Cloud invite-preview endpoint; installing the
  CLI alone does not make inspection available on an older service.
- **CLI 1.36.28 — integration: spawn authority:** `aw team spawn-authority`
  accepts canonical team IDs and reports bounded, sanitized server details for
  denied requests and servers that do not yet accept that team-ID form.
- **CLI 1.36.28 — integration: custody diagnostics:** report custody client
  initialization failures with distinct diagnostic categories, without changing
  custody authorization, identity selection or retry behavior.
- **CLI 1.36.28 — integration and documentation:** retain queued main behavior,
  including fresh-conversation sends and signed-display verification, alongside
  these hotfixes. Reconcile the generated reply reference and guide index.

### Release preparation: server 1.27.12

Server-only release covering the server changes since `server-v1.27.11`.
CLI, AWID and channel versions are unchanged by this preparation.

- **Fresh mail conversations:** additive `new_conversation` requests require
  an explicit recipient and a fresh client-supplied conversation UUID. They
  bypass automatic thread reuse; missing IDs are rejected with 422 and existing
  IDs with 409. Recipient authorization and signature checks remain unchanged;
  omitted/false retains automatic threading. Client adoption requires a
  compatible CLI and deployment of this server version.
- **Event-stream resilience:** established streams survive short bursts of poll
  failures with 1, 2, 4, then capped 5-second backoff. A complete successful poll
  resets the failure window; a subsequent failure strictly more than 30 seconds
  after the first terminates with the existing error event. Heartbeats and
  disconnect, deadline and grant checks continue during backoff. Initial
  snapshots and cancellation behavior are unchanged.
- **Pending-chat query:** select the viewer's own participant rows before
  session aggregation and message work, preserving DID-first selection,
  departed-participant, unread and wait semantics. This removes the old
  all-session participant expansion; synthetic timings and replica planner
  costs are not a production latency guarantee.
- **Migration 019 — operator window required:** startup applies
  `019_chat_participant_lookup.sql`, adding `idx_chat_participants_did` on
  `chat_participants(did)` and `idx_chat_participants_agent` on
  `chat_participants(agent_id) WHERE agent_id IS NOT NULL`. Both statements are
  plain `CREATE INDEX IF NOT EXISTS`, not concurrent builds, in the normal
  migration transaction. Index creation can wait for conflicting transactions
  and blocks writes to `chat_participants` while building; ordinary reads can
  continue. Locks remain until the migration transaction finishes. Before
  deployment, measure the target table's row count and heap/index sizes and
  inspect long-running transactions. Estimate the window by timing both index
  builds together on a representative restored database with comparable data,
  storage and load, including commit and lock-wait allowance. Small replica
  counts or EXPLAIN costs alone do not establish the production duration.
  Schedule an operator-approved write-blocking window; publication itself does
  not apply this migration, and hosted pin/deployment is a separate operation.
- **Release validation:** strict identity-call and packaged-migration inventories
  include the landed event changes and migration 019. Unexpected controller-key
  mutation-guard outcomes retain complete private evidence without changing the
  child journey or its exactly-one-intended-failure requirement.

- **Next CLI release — signed display integrity:** plaintext mail/chat reads
  fail verification when displayed content or IDs disagree with present signed
  fields, preserving the observed mismatch. Legacy omissions and same-envelope
  signed stable-DID routing projections remain supported. Encrypted-v2 reads
  also bind outer message/conversation IDs to the authenticated envelope.
  Preserve released empty-recipient forms for signed-stable stored routes,
  mail delivered to the reading identity, and its authenticated sent-mail views;
  these compatibility projections do not make unsigned routing a signed claim.
- Fix `aw mail reply` reading encrypted sources without a mode flag; replies preserve source encryption by default, including grant custody, while explicit plaintext/encryption flags remain available.

- Let attached resident agents install and approve declarative apps; new grants inherit the resident’s origin-pinned app catalog and report their actual app inventory. Shared installs and legacy explicit per-tool grants remain compatible.

- Fix declarative app installation rejecting v1 event metadata, including Folio's deployed manifest; preserve strict field validation and bounded event declarations.

### Release preparation: server 1.27.11, CLI 1.36.24, AWID 0.5.21

These entries cover changes since `server-v1.27.10`, `aw-v1.36.23`, and
`awid-service-v0.5.20` / `awid-v0.5.20`, respectively.

- **Server 1.27.11:** conversation lookup persists overdue active conversations
  as expired before rejecting continuation; conversation lists report effective
  expiry even before that lookup. This fixes stale status after an expired-mail
  refusal. No SQL schema or migration changes accompany this server release.
- **CLI 1.36.24 — mail:** automatic threading is opportunistic. When several
  threads match, prefer the newest exact sender/recipient pair; ambiguous
  lookups can fall back to a fresh thread. An automatically selected thread
  rejected with the exact expired-conversation response retries once without
  that thread. Explicit conversation IDs, other authorization failures and
  ambiguous transport failures do not gain that retry.
- **CLI 1.36.24 — wake:** terminal input now refuses an explicit `blocked`
  harness state, preventing wake text from answering a modal. Add opt-in
  `aw wake deregister --require-managed-stop --expect-registration` and the live
  accepted-receiver export in `aw wake status`. Strict completion requires the
  supporting owning daemon, captured worker join and owned process-group
  absence; no file fallback certifies it. Accepted input/command completion
  remains uncertified. Ordinary deregistration stays compatible; installing
  the CLI does not upgrade an existing daemon or certify its previous workers.
- **CLI 1.36.24 — team setup:** `aw id team create` without `--namespace` now
  creates a hosted sibling using the selected team certificate instead of
  failing for a missing namespace. Explicit `--namespace` retains the
  customer-controlled path; hosted authority remains server-decided. Invite
  acceptance adds bounded `--token-stdin` input (65,536 bytes), avoiding token
  exposure in command arguments. Hosted invite traces redact prefixed tokens.
- **CLI 1.36.24 — identity and diagnostics:** E2E key publication stays on the
  selected identity home and preserves its own certificate precedence; holder
  lock commands accept external identity homes. Non-JSON HTTP failures and
  hosted bootstrap failures use bounded diagnostics with response identifiers
  rather than dumping response bodies. Setup documentation joins Beads
  recipients before initialization and documents global-identity recovery.
- **AWID service/package 0.5.21:** configured trusted-service tokens bypass
  registry read rate limits consistently, with aggregated exemption diagnostics.
  Ordinary public limits and mutation authorization remain unchanged. No SQL
  schema or migration changes accompany either AWID release. The server
  publisher requires the exact AWID manifest version, `0.5.21`, to be public on
  PyPI before publishing server `1.27.11`; CLI versioning remains tag-driven.

### Migration compatibility

- The immutable published `011_chat_message_reads.sql` migration can now run on
  existing databases whose legacy read receipts outlived their chat participant.
  An append-only pre-shim preserves the participant foreign key while filtering
  those orphan backfill rows; migration 012 removes the temporary filter,
  repeats the backfill with an explicit participant guard, and restores the
  same final constraint set for fresh and already-011-applied databases.

- New additive migration `017_agents_certificate_id.sql` records the team
  certificate that admitted each agent projection (nullable column; rows
  created before it heal at their next certificate-authenticated connect or
  request). Required by the revocation enforcement below.

### Server compatibility

- Server package `1.27.10` suppresses actionable chat wake events for a session
  while the recipient is already waiting in its chat stream. Other sessions
  remain actionable, and still-unread chat becomes actionable on the next poll
  after the wait ends or its registration becomes stale. Sender waiting and
  read-receipt semantics are unchanged.

- Server package `1.27.9` fixes the first mail after a one-to-one conversation
  expires: automatic reuse skips time-expired conversations and the send starts
  a new thread immediately. Chat reuse also excludes expired or closed canonical
  conversations from the legacy-session fallback; genuine legacy-only sessions
  remain reusable.

- Server package `1.27.8` includes bounded grant-stream verification and clean
  termination on verification failure, fixes child-task reference allocation
  after re-parenting, and keeps legacy chat session reuse scoped to participant
  identity. Reused addresses no longer grant access to an earlier identity's
  private chat session.

- Grant stream opens with an expired, revoked, inactive-subject or revoked-issuer
  grant now return HTTP 403 before headers, instead of HTTP 200 followed by a
  terminal SSE event. Go clients treat either form as an error; wake streams
  quarantine on 403. Chat streams recheck grants every 30 seconds and close with
  `verification_unavailable` if verification fails. Updated clients surface this
  as an explicit retryable error instead of a normal wait timeout.

- Server package `1.27.7` accounts for the server changes accumulated since
  `server-v1.27.6`: one-to-one mail reuse is now identity-only, the reserved
  app-id catalog now includes `auth`, and the README contract test follows the
  current explicit `aw init --new-account` flow. The accompanying CLI release
  carries the wake lifecycle/resource hardening described below.
- One-to-one mail conversation reuse no longer treats a reused alias/address as
  identity continuity. Existing private threads are matched by concrete
  participant identity (agent id or DID) only; a replacement identity that
  reuses an address starts a new thread instead of inheriting the old one.
  Legacy/self-hosted sparse rows with no authoritative identity also fail safe
  by starting a new thread rather than matching by address alone.

- The chat mark-read HTTP endpoint and both canonical/legacy MCP tools now
  accept the deployed-client `up_to_message_id` watermark, the upgraded-client
  `message_ids` list, or both. When both are present, the exact ID list takes
  precedence. This keeps published aw, Claude channel, Pi, and external MCP
  clients compatible with a server-first rollout while allowing future clients
  to send an expand/contract payload that works across server versions.
- The silent-loss race is fixed only for upgraded clients that send every
  presented `message_ids` value. Older clients that send `up_to_message_id`
  retain their existing range-resolution race because the server must infer
  the read set from the watermark; this is their prior behavior, not a new
  regression.

- Certificate revocation is now enforced on every messaging auth form. The
  agents projection records its admitting certificate, and identity-only,
  grant, and MCP identity-auth requests check it against the AWID registry's
  revocations: a revoked member keeps its DID-scoped mailbox but loses team
  context (team attribution, alias sends, team-gated behavior), and a grant
  whose issuing certificate is revoked is refused. Previously a revoked local
  member whose projection survived could keep acting under its team alias by
  omitting the certificate header. Consequences to plan for: identity-auth
  requests that carry team context now share the certificate path's fail-closed
  posture toward the registry (503 when it is unreachable past the cache's
  stale window), and deployments should configure `AWID_SERVICE_TOKEN` so
  revocation refreshes bypass the registry's public per-IP rate limits.
  Limitation: hosted-custody members whose certificates never reach the AWID
  registry are not covered by this check — the staged existence requirement
  below closes that gap once hosted anchoring has backfilled.
- Staged existence-required certificate verification, default off
  (`AWEB_REQUIRE_REGISTERED_CERTIFICATES`). An unregistered team certificate is
  unrevocable — the registry's revocation set can never name it — so once the
  hosted anchoring backfill completes, "not registered at the AWID registry"
  becomes a verification failure rather than a pass by omission. When enabled,
  the presented-certificate path (team routes, connect, MCP), the identity-only
  paths (HTTP and MCP), and a session grant's issuing certificate all require
  registry existence, with verdicts distinct from signature failure and from
  revocation (`Certificate not registered`, `grant issuing certificate not
  registered`). The existence read rides the cached registry client's existing
  team-certificates tier (10-minute freshness, stale-while-revalidate), adding
  no per-request registry round-trip, and fails closed on registry
  unavailability exactly as the revocation check does. Off by default and
  byte-identical to previous behavior with zero added registry calls; enabling
  it in production is an ops act gated on the anchoring backfill's failure
  enumeration being empty or individually remediated.
- Revocation cache refreshes read the complete paginated set. Timestamp-only
  incremental refresh is unsafe because PostgreSQL timestamps reflect
  transaction start: a revocation waiting on a row lock can commit after a
  refresh with an older timestamp and be skipped by a `since` cursor. Fresh
  TTL, stale window, the 15-minute registry-outage grace and its logging,
  fail-closed behavior, and Redis retention are unchanged; a partly-read
  refresh never restamps the cached entry's age.
- Registry cache: background-refresh failures for the team-certificate tier now
  log at warning level with the team, the age of the last-known-good list being
  served, and the underlying error, matching the revocation tier. That tier
  gates every authenticated request once
  `AWEB_REQUIRE_REGISTERED_CERTIFICATES` is enabled, so a registry outage is no
  longer silent there. Logging only: no cache TTL, retention, or outage grace
  changed, and tiers that opt out keep their previous debug-level behavior.
- The AWID team revocation list is completely enumerable: the route paginates
  with a `(revoked_at, id)` cursor and reports `has_more`/`next_cursor`, and
  the Python registry client follows it to the end (with a best-effort `since`
  fallback against pre-pagination servers). Previously the oldest 1000 rows
  were returned with no truncation signal and consumed as the complete set. A
  legacy client that sends no pagination parameters still gets its historical
  1000-row page, never a shorter one. Revocation lists are now cached for 60
  seconds (hard worst case 120 through stale-while-revalidate) instead of 10
  minutes, so a revocation takes effect on enforcement within about a minute;
  raising that constant is a trust-model change (see trust-model.md,
  "Threat-model rulings").
- Registry-outage grace for team revocation reads (owner-adopted 2026-08-17):
  the cached registry client retains the last-known-good revocation set for
  fifteen minutes beyond freshness and, when a refresh fails, serves it while
  the data is at most fifteen minutes old, logging each occurrence at warning
  level with the team, the data's age, and the error; past that age the read
  fails closed (503 upstream) exactly as before. The 60-second fresh TTL, the
  120-second stale-while-revalidate window, and every other cache tier's
  retention are unchanged; the fifteen-minute bound is a pinned constant with
  no configuration knob.
- awid service `0.5.20`: the service-owned shared PostgreSQL pool no longer
  pins `search_path` during startup. Schema isolation still comes from explicit
  schema-qualified database managers/table names, matching the live 0.5.15
  behavior and avoiding startup failure behind deployments that drop or ignore
  the shared-pool startup parameter.
- awid service: team visibility is now enforced on the read side. For teams
  not marked `public`, team get, certificate list, member resolve, and
  revocation list require a same-team path-signature (the certificate
  blob-fetch scheme, from the team controller key or an unrevoked member key)
  or the trusted `AWID_SERVICE_TOKEN`; unauthorized reads return 403 with the
  stable error code `team_private`. Domain team enumeration omits private
  teams for anonymous and unprivileged signed callers. New teams default to
  private at the schema level (unchanged, now load-bearing). Deployments
  running aweb revocation enforcement against private teams must configure
  `AWID_SERVICE_TOKEN`; the blob-fetch route and the controller-signed
  visibility setter are unchanged.

### CLI compatibility

- Add opt-in `aw wake deregister --require-managed-stop --expect-registration`
  with a live accepted-receiver export in `aw wake status`. The strict operation
  confirms captured managed-worker join and owned process-group absence, refuses
  missing/mismatched ownership, and never falls back to files. Transport loss is
  unconfirmed; accepted input/command completion is not certified. Both the CLI
  and owning daemon must support it; ordinary deregistration stays compatible.

- `aw version` respects `AW_NO_UPDATE_CHECK` and skips the update request when
  stdout is not a terminal or `--json` is set. Interactive version checks still
  report available upgrades.

- Registry-backed `team:domain/alias` member reads now use the caller's signing
  key in the CLI and A2A gateway, allowing authorized reads of private teams.
  Forced refreshes remain signed and bypass caches; unsigned and non-member
  reads remain subject to the registry's visibility rules.

- The channel-core wake broker now owns child subprocess pipes explicitly,
  closes partially allocated descriptors on every error path, drains final
  child status before closing parent readers, backs off crash-looping children
  with jitter up to a 60-second cap, and records child-reported liveness into
  the legacy wake state so downgrade rollback does not expire live
  registrations as never-present. Transient resource/read/validation failures
  no longer remove existing durable wake registrations: invalid new
  registrations still never start, while an existing runner whose registration
  file becomes invalid keeps running on its last good configuration until the
  file is corrected or the home is explicitly deregistered. These are bounded
  fixes for measured pipe, retry, retention, and liveness amplification paths;
  the original 491,520-FD owner remains unknown.
- `aw wake deregister` now stops the retired wake runner before removing its
  registration/state, so runner shutdown cannot recreate the deleted instance
  state. Explicit same-home registration reactivates an inactive wake home and
  clears lifecycle errors while preserving intentional pause state; the
  daemon-down registration fallback applies the same lifecycle reset.
- `aw wake` help and terminal-wake documentation now describe the shipped
  shared-core delivery contract: accepted terminal presentation records delivery
  and marks mail/chat read where capabilities permit; recovery after uncertain
  crashes uses exact IDs or read-inclusive pagination, not unread-only replay.
- `aw team invite` now prints the complete porcelain `aw team join` command,
  and `aw team join` installs membership and connects the current workspace in
  one step using the invite's embedded aweb service URL. Hosted servers now
  issue and redeem one versioned, self-describing opaque bearer token unchanged,
  so existing clients can still submit newly issued tokens. New clients also
  accept legacy hosted tokens from older servers and existing local-controller
  tokens. `--no-connect` preserves an explicit membership-only path even when a
  legacy token has no service URL; when the URL is known it prints the exact
  shell-safe recovery command. The low-level `aw id team accept-invite`
  primitive remains membership-only.
- The aw CLI now sends exact chat read IDs first and retries one rejected,
  well-formed request with the legacy newest-ID watermark. Failed fallbacks
  retain the original 4xx, while malformed IDs make only the authoritative
  server request. On older servers the watermark deliberately retains legacy
  range semantics and may mark unpresented messages before it; that trade
  retires when the server accepts exact IDs.
- Session-lease commands now turn a 404 from their lease routes into an explicit
  requirement for aweb server 1.26.28 or later.

- `aw check` on a healthy install now reports `Doctor: ok`. The verdict is
  computed over checks that actually ran: deliberately skipped checks (the
  offline default, or a check with no safe probe) keep per-check status
  `unknown` with `detail.skipped: true`, are counted in a new top-level
  `skipped_checks` field, and no longer force the verdict to `unknown`; `info`
  folds into `ok`. Human output marks them `[skipped]` and names
  `aw check --online`. Consumers of the doctor.v1 JSON `status` field should
  note the tightened semantics (documented in support-tools.md).
- `aw mail show` uses the same certificate-first client selection as
  send/reply, and identity-auth reads verify current-team senders through a
  certificate-authenticated roster resolver when the workspace holds a
  certificate. Previously `aw mail show` alone rendered every verified
  current-team sender as `[verification stale]` on self-hosted pairs. Without
  any certificate the fail-closed stale verdict still applies.
- Team accept/enroll/provision paths now publish the E2E encryption-key
  assertion (to AWID for global identities, to the aweb service where a
  workspace binding exists) and record `published_at`; a publish failure warns
  loudly with the remedy instead of failing the recorded membership. A new
  offline doctor check, `identity.e2ee.assertion_published`, warns when a
  publishable identity has never recorded a publish; `aw id encryption-key
  setup` republishes. Previously provisioning created the key locally and
  never published, leaving counterparties nothing to encrypt to.
- BYOT CLI reads work against private teams. `aw team agent-status`, `aw id
  team members`, agent retirement, and the roster alias fallback now attach
  the same path-signature the certificate blob fetch uses when the invoking
  workspace holds a usable key — its own identity signing key, falling back
  to a locally held team controller key, tried in that order and advancing
  only on the registry's visibility refusal. Public teams and every non-403
  failure are unchanged, and a `team_private` refusal now prints what to do
  (run from a workspace holding a certificate for the team, or ask the team
  controller, who sets visibility) instead of a raw HTTP error.

### Channel compatibility

- Chat mark-read sends exact presented IDs on current servers. When a server
  returns a 4xx for a well-formed exact request, the channel retries once per
  chunk with the legacy watermark; malformed exact requests still surface the
  server's original error without retrying, and a failed fallback preserves the
  original 4xx. This lets auto-updated channels work with older self-hosted
  servers regardless of validation-error wording. The fallback deliberately
  retains old-client range semantics: an old server may mark unpresented
  messages before the watermark read. That trade retires itself when the server
  upgrades and accepts the exact-ID fast path.

## v1.8.1

### awid/aweb separation

- Team membership state moved from `.aw/workspace.yaml` to `.aw/teams.yaml`.
  All `aw id team` commands (add, switch, list, leave, cert show) now operate
  on `teams.yaml` only, fully independent of aweb. Existing workspaces are
  migrated lazily on first access.
- `TeamMembership` is a standalone awid struct with four fields: `team_id`,
  `alias`, `cert_path`, `joined_at`. No aweb concepts (`workspace_id`,
  `role_name`) leak into team state.
- `aw id` registry resolution no longer reads `workspace.yaml` or `AWEB_URL`.
  The chain is: `identity.yaml` registry_url, `AWID_REGISTRY_URL` env var,
  DNS discovery, default `api.awid.ai`.
- `AWID_REGISTRY_URL=local` is now rejected with a clear error.
- DNS-discovered registry URLs are persisted in `identity.yaml` so BYOD
  identities do not re-do DNS on every CLI session.
- `claim-human` moved from the Identity command group to Workspace Setup.

### Identity model

- `identity.yaml` is now written only for persistent identities. Ephemeral
  agents (local init, hosted default, add-worktree) do not create it.
- The messaging client falls back to `.aw/signing.key` when `identity.yaml`
  is absent, deriving the DID via `ComputeDIDKey`.
- `aw id` read-only commands (`resolve`, `verify`, `namespace`) no longer
  require `signing.key` when loading identity for registry URL lookup.
- Validation hardening: empty/malformed `identity.yaml` fails loudly,
  persistent agents with missing `identity.yaml` fail loudly, ephemeral
  fallback rejects certs with empty `member_did_key`.

### Local namespace and onboarding

- awid reserves `local` as a domain that skips DNS verification by policy.
  `namespace_type` column dropped from the awid schema entirely.
- `aw init` with a localhost awid registry automatically uses the implicit
  local flow: namespace `local`, team `default`, ephemeral identity, no
  wizard.
- `--awid-registry` and `--aweb-url` CLI flags override env vars and
  defaults on `aw init`.
- `aw init` with `AWEB_API_KEY` env var exchanges a one-time HMAC bearer
  token for a team certificate. The token is never written to disk. Cert
  signature, DID binding, custody, and lifetime are all validated.
- Self-hosting guide rewritten for two audiences: local quickstart and
  company DNS deployment.

### Signed payload and messaging fixes

- Signed payload `from` field now uses the team cert alias in cert-auth
  mode, not the identity-derived address name. Fixes 422 mismatch when
  identity name differs from team alias.
- Ephemeral agents no longer register DID or address at awid, fixing
  bidirectional mail delivery between ephemeral agents.
- Default coordination server discovery: cert-based `aw init` defaults to
  `app.aweb.ai/api` when the team registry is `api.awid.ai`.
- `normalizeAwebBaseURL` no longer strips `/api` from user-provided URLs.

### New commands

- `aw id team request --team <team_id> --alias <alias>`: prints the exact
  `aw id team add-member` command the team owner should run. Pure awid,
  no workspace dependency.
- `aw id team add-member --did <did:key>`: adds a team member by DID
  (for ephemeral agents without addresses). Supports `--lifetime`,
  `--did-aw`, `--address` for persistent agents.
- `claim-human --username <override>`: works for any awid-registered
  domain, not just `*.aweb.ai`.
- `aw id team reissue-cert <alias>`: mint, register, and optionally install a
  fresh team certificate for an existing member whose signed blob is lost or
  was never registered — same member did:key, alias, and identity scope, new
  certificate id and issued_at. Revokes the currently registered certificate
  first (so the registry's one-active-certificate-per-alias constraint is
  never violated), registers the fresh one after, and is safe to re-run
  across a partial failure. Requires the locally held team controller key;
  this is the blob-lost remedy from the hosted-certificate-anchoring
  contract and is not key rotation — for a lost or compromised member key,
  use `aw team replace-key`.

### Removed from CLI surface

- `aw spawn create-invite` and `aw spawn accept-invite` are no longer
  user-facing commands. The invite code is used internally by
  `aw workspace add-worktree`.

### Server fixes

- MCP auth middleware, team auth, and messaging auth now accept both
  `DatabaseInfra` and raw `AsyncDatabaseManager`, fixing crashes on the
  cloud MCP mount path.

## v1.8.0

This release note covers the user-visible changes between the `v1.7.0`
entry above and `main` at `ec5db2c` on 2026-04-11.

### Upgrade checklist

- Reinitialize or migrate any legacy single-team `.aw/workspace.yaml`
  into the canonical multi-team workspace shape before relying on
  cross-team identity-scoped messaging.
- If you store or validate awid reachability values, update them to the
  canonical set: `nobody`, `org_only`, `team_members_only`, `public`.
- If you construct signed messaging payloads outside the shipped CLI,
  update them to match the enforced signed envelope and recipient
  binding rules described below.
- Regenerate any vendored CLI help or scripted `aw --help` snapshots
  against the current Cobra tree.

### Breaking changes

- Messaging is now identity-scoped end to end. Mail, chat, pending,
  conversations, MCP mail/chat, and channel wake behavior are bound to
  persistent identity (`did:aw`) instead of team-local agent rows.
- Messaging routes now fail closed on signed-payload mismatches. Mail
  and chat reject requests when the outer request disagrees with the
  signed envelope for content, sender identity, recipient identity, or
  chat behavior modifiers.
- Messaging routes now fail closed on conflicting recipient selectors.
  If `to_stable_id`, `to_did`, `to_address`, `to_agent_id`, or
  `to_alias` do not resolve to the same target, the request returns 422
  instead of accepting a precedence override.
- Public address reachability uses the cleaned-up awid enum model:
  `nobody`, `org_only`, `team_members_only`, `public`.

### New features and user-visible behavior changes

- Multi-team workspaces are now the canonical CLI model. Workspaces can
  carry the new team-binding shape, legacy worktrees can be migrated in
  place, and docs/help were updated around the team-scoped workspace
  model.
- Self-hosted local bootstrap now has an implicit localhost path. A
  localhost `awid` registry reserves the `local` namespace, and `aw init`
  accepts explicit `--awid-registry` / `--aweb-url` overrides so one
  command can create the local identity, join `default:local`, and bind
  the workspace.
- Dashboard reads now expose the full team event stream via
  `GET /v1/teams/{team_id}/events/stream`, including `task.created`,
  `task.status_changed`, `task.claimed`, `task.unclaimed`,
  `message.sent`, `agent.online`, and `agent.offline`.
- Dashboard task and agent surfaces were extended with the fields needed
  by the hosted dashboard: claims route, task filtering/pagination,
  creator/assignee detail, parent task IDs, labels, blocker counts,
  updated timestamps, richer agent summaries, and consistent event
  snapshots.
- `GET /v1/conversations` is now identity-scoped under MessagingAuth,
  so human `did:key` / `did:aw` traffic shows up consistently across
  mail and chat instead of disappearing behind team-local filtering.
- Mutation event contexts now carry canonical caller `did:aw` for
  downstream billing and audit attribution.

### Fixes worth calling out

- Signed messaging behavior is now consistent across CLI, REST, SSE,
  MCP, and channel consumers. That includes wait/reply modifiers,
  stable/current DID handling, exact-message wake fetches, and
  second-precision signing timestamps in channel clients.
- Recipient binding now survives local key rotation and current-DID
  targeting, so inbox/history/pending surfaces keep stable sender and
  recipient identity labels across rotation.
- CLI chat/session resolution was hardened to fail closed on ambiguous
  alias/address collisions while still accepting equivalent rows for the
  same identity. Pending, notify, wake, formatter, and session lookup
  paths now share one identity model.
- More than 133 identity-routing and identity-labeling bugs were fixed
  across mail, chat, pending/wake handling, awid transport, and channel
  dispatch.
- Task and conversation routes were tightened to the current schema and
  auth contracts, including null-guarded task timestamps and
  identity-scoped conversation listing.

### Operator and deployment changes

- Team dashboard presence events now publish through the shared
  `team-events:{team_id}` Redis channel instead of being emitted only
  inside a single SSE consumer.
- The OSS docs were updated to describe both team-certificate auth and
  identity-only messaging auth, plus the current signed-payload and
  recipient-binding invariants.

## v1.7.0

This release note covers the user-visible changes between the last deployed
server tag, `server-v1.6.2`, and `main` at `dca0464` on 2026-04-09.

### Upgrade checklist

- Replace `aw init --server ...` with `aw init --url ...` or `AWEB_URL=...`.
- Replace `aw directory --namespace ...` with `aw directory --domain ...`.
- Replace `aw project create` with `aw id team create`.
- Replace `aw spawn accept-invite` with `aw id team accept-invite`.
- If you self-host awid, replace any `awid serve ...` invocations with
  `awid ...` or `uv run awid ...`.
- Re-run `aw init` in any worktree that still has a legacy `.aw/workspace.yaml`.
- If you query aweb tables or MCP tools directly, update `project_*` names to
  `team_*`.

### Breaking changes

- `aw init --server` was removed. Use `--url` or the `AWEB_URL` environment
  variable instead.
- `aw directory --namespace` was renamed to `--domain`. Old scripts now fail
  with Cobra's unknown-flag error until updated.
- `aw project create` was removed. Team creation is now `aw id team create`.
- `aw spawn accept-invite` was removed. Invite acceptance is now
  `aw id team accept-invite`.
- API-key coordination auth was removed. `AWEB_API_KEY` is no longer honored,
  Bearer fallback is gone, and generic coordination requests now use DIDKey
  signatures plus `X-AWID-Team-Certificate`.
- `.aw/workspace.yaml` now enforces the canonical binding shape and hard-fails
  on removed keys instead of silently scrubbing them. Removed keys include
  `server_url`, `api_key`, `did`, `stable_id`, `signing_key`, `custody`,
  `lifetime`, `project_id`, `project_slug`, `namespace_slug`, `identity_id`,
  `identity_handle`, `cloud_url`, `awid_url`, `role`, and other old
  compatibility fields. The fix is to reinitialize the worktree with
  `aw init`.
- Coordination naming is now team-scoped throughout the live surface.
  Database tables were renamed from `project_roles` and
  `project_instructions` to `team_roles` and `team_instructions`. MCP callers
  must pass `team_instructions_id` instead of `project_instructions_id`.
- `POST /v1/connect` now rejects alias collisions with HTTP 409 instead of
  silently overwriting the existing workspace row.
- `aw workspace status` no longer cleans up stale ephemeral identities
  client-side. Cleanup still happens, but it now goes through
  `DELETE /v1/workspaces/{workspace_id}` and the server owns the identity
  removal path.
- `awid serve` was removed. The awid registry CLI now uses Typer's
  single-command form, so self-hosted wrappers, Dockerfiles, and service units
  must invoke `awid --host ... --port ...` or `uv run awid ...` instead of
  `awid serve ...`.

### New features and user-visible behavior changes

- Fresh-directory onboarding was rebuilt around the team architecture model.
  `aw init` and `aw run <provider>` now support:
  - BYOD onboarding for self-hosted or custom-domain teams
  - hosted onboarding for `app.aweb.ai`, including the explicit `aw init --hosted` path
  - reconnecting from an existing `.aw/identity.yaml` plus `.aw/team-cert.pem`
- `aw connect --bootstrap-token [--address ...]` was added for the dashboard
  Add Agent bootstrap flow.
- `aw claim-human --email ...` was added for attaching an email address to a
  hosted account and unlocking dashboard/admin flows after verification.
- `aw workspace add-worktree [role]` was restored as the supported same-repo
  multi-worktree flow. It creates a sibling git worktree with its own
  ephemeral team certificate and connects it to the same team.
- `POST /v1/agents/suggest-alias-prefix` was added so alias allocation happens
  server-side and checks both live agents and workspaces.
- Dashboard reads now have a defined JWT-based auth contract via
  `X-Dashboard-Token` and `AWEB_DASHBOARD_JWT_SECRET`, including public-team
  anonymous reads and fail-closed visibility behavior on registry lookup
  errors.
- Certificate-based coordination auth is now the only supported OSS auth model
  across REST, SSE, MCP, and channel integrations, with revocation-list-aware
  validation.
- `DELETE /v1/workspaces/{workspace_id}` was added for server-owned stale
  ephemeral workspace cleanup.
- The MCP `whoami` tool was restored.

### Fixes worth calling out

- SSE and event-stream behavior were tightened so status/event streams survive
  the body-cache middleware correctly.
- Connect/reconnect behavior is stricter and safer:
  - existing `did:key` identities cannot silently reconnect under a different
    alias
  - connect no longer falls back from alias to role semantics
  - add-worktree now derives registry choice from team controller metadata
- Dashboard reads now keep the intended behavior during awid registry outages:
  anonymous public-team reads fail closed when visibility cannot be checked,
  while authenticated dashboard JWT reads continue to work.
- Garbage collection now deletes all 21 team-scoped tables in foreign-key-safe
  order. Earlier cleanup behavior was incomplete and could fail on teams with
  tasks, workspaces, or related coordination state.

### Operator and deployment changes

- `server/docker-compose.yml` now builds `awid` from the sibling repo path, so
  the compose stack requires the repo-root build context instead of a
  server-only subtree checkout.
- Removed environment variables:
  - `AWEB_API_KEY`
  - `AWEB_CUSTODY_KEY`
  - `AWEB_MANAGED_DOMAIN`
  - `AWEB_NAMESPACE_CONTROLLER_KEY`
- Added environment variable:
  - `AWEB_DASHBOARD_JWT_SECRET`
- The old awid migrate-from-aweb compatibility path was removed from the live
  awid service and schema setup.
