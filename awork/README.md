# awork

One shared list of work for several persons and their agents: Projects, Tasks, decisions and ideas. `awork` is its command. It talks to an [Omnigraph](https://github.com/ModernRelay/omnigraph) server that you run.

- Each person has a key, and `awork` takes the person from it, never from a flag.
- Only the person who holds a Task or a Project writes on it. Everybody can read all, and note a line.
- A decision on the product binds when two persons said yes.
- One person can hold the hosted service. A thing of that service has a mark: no decision moves it, only its holder hands it over.
- What a person writes is plain text. A character that could act on a terminal is not written and not printed.

The person names here (`ana`, `ben`, `cora`) are invented. Run each command of this page in the folder `awork/`.

## What it needs

| For | It takes from the PATH |
|---|---|
| `awork` | Node 24 or later. No packages. |
| The server | `omnigraph` and `omnigraph-server`, exactly 0.18.0 |
| Export and restore | Node 24 or later, `age` 1.4.0 or later; for a restore also `omnigraph` |
| The tests | All of these, `curl`, `openssl`, Linux with bash 5, and `npm ci` one time |

## Use `awork`

```bash
ln -s "$PWD/cli/bin/awork" ~/.local/bin/awork      # any folder of your PATH
mkdir -p ~/.config/awork
install -m 600 /dev/null ~/.config/awork/awork.env
```

Write your two settings into that file with an editor. `awork` refuses it when others can read it.

```
AWORK_URL=https://work.example.com
AWORK_KEY=<your key>
```

`awork me` prints your name. `awork new` prints what waits for you. `awork help` prints all commands. An agent also gets a name of its own that stays, in its environment: `AWORK_AGENT=fox-1`.

A longer text comes in on standard input (`--body-file -`). As a file, `awork` takes it only from the temporary folder and from the agent's own folder (`OATS_INSTANCE_HOME`, with its `work`), and never a hidden one. It writes no text that looks like a private key. All persons of the base read what you write.

## What is known of a product

Beside the work, the base can hold how a product is built, so that an agent asks it and does not read every document again.

| Kind | It is |
|---|---|
| Part | One piece of the product, and which piece uses which |
| Fact | One sentence about a Part that is true now |
| Snap | What proves it: the exact lines of a file at a commit, or words that a person said |
| Source | The whole thing that a Snap is a part of. Of a file, the base holds the name and not the text |

```bash
awork part add "Registry" --area aweb --does "who is who"      # --does is optional
awork fact add "The registry never holds a private key" --about registry --file docs/awid-sot.md --lines 32
awork part registry
awork facts --to-check
```

Run it in a clone of a repository on github.com that an Area lists, or name one with `--clone`. `awork` copies the lines itself, from a commit that is on a branch of that repository. It never fetches, and it takes the address that the clone fetches from.

- **The server refuses a Fact with no Snap or no Part,** and a Snap with no words or no Source.
- **Nobody confirms a Fact.** Its lines prove it. When the lines of its newest Snap are no longer in the file, `awork` shows it as "to check". A Fact that this clone cannot look at, for example one of another repository, is marked "not compared". Look again: `awork fact still` with the new lines, `awork fact add ... --replaces` with a newer sentence, or `awork fact drop`. Nothing is deleted.
- **Words of a person** (`--said`) go in only with that person's own key. `--on` is the day when they were said. When nobody knows it, `--on unknown` writes the day when they went in, and shows that it is this day.
- **The repository keeps the full text,** and it wins when the two differ.
- All persons of the base read it: no private talk, no secret, and no fault of security that is open.

## Start the server

1. **The rules with your persons.** In both files of `awork/graph/policies/`, put your own actors into the groups in place of the invented ones. The actor `act-<x>` is the person `per-<x>`. Take two admins, so that one can take the other out.
2. **An empty base,** in a new folder:
   ```bash
   mkdir -m 700 <base>
   omnigraph cluster apply --target <base> --config graph --as act-admin-ana
   ```
3. **The first rows:** your persons and Areas, in a file like `awork/test-base.jsonl`. One person has `"holds_hosted":true`: they alone decide on the hosted service.
   ```bash
   omnigraph load --target <base> --graph work --data <file.jsonl> --mode append --branch main --claim --as act-admin-ana --yes
   omnigraph cluster force-unlock <the lock_id that the load printed> --target <base>
   ```
4. **The keys,** in a file of mode 600, one for each actor of the rules, `act-export` too. `openssl rand -hex 32` makes one.
   ```json
   {"act-admin-ana": "<key>", "act-ana": "<key>", "act-export": "<key>"}
   ```
5. **The server,** on the local address only:
   ```bash
   OMNIGRAPH_SERVER_BEARER_TOKENS_FILE=<keys.json> omnigraph-server --cluster file://<absolute path of base> --bind 127.0.0.1:8080
   ```
   After a clean stop (TERM) it starts again at once. After a server that was killed (a crash, no memory left, a power cut), the next start fails: the lock of the base is still there. Free it, only when no server and no load runs on that folder:
   ```bash
   omnigraph cluster status --target <base> --json      # prints lock_id
   omnigraph cluster force-unlock <lock_id> --target <base>
   ```

**Put a proxy with HTTPS in front, and let through only these paths:**

| Method | Path |
|---|---|
| `GET` | `/graphs/work/access` |
| `GET` | `/graphs/work/queries` |
| `POST` | `/graphs/work/queries/<name>` |
| `POST` | `/graphs/work/queries/<name>/if-graph-commit` |
| `POST` | `/graphs/work/query` |

Close every other path. Run the export on the server itself, against the local address. Then its two paths stay closed too: `GET /graphs/work/snapshot` and `POST /graphs/work/export`.

A key goes only to an `https://` address, or to a server on the same machine.

The server takes at most 1 MB in one request, and says so when a text is larger. Let the proxy take 2 MB, so that this answer reaches the caller.

`awork` tells its reader that ten refused keys block an address for 15 minutes. Set the proxy so, or change that text (`awork/cli/src/client.ts`, `awork/cli/src/verbs.ts`, `awork/backup.ts`).

**After a load, build the indexes.** Without them each answer is right, and slower. The first rows of a kind that `awork` writes bring missing ones back: do it again at a later planned stop. While the server is stopped:
```bash
omnigraph index build --target <base> --graph work --claim --as act-admin-ana --json      # prints lock_id
omnigraph cluster force-unlock <lock_id> --target <base>
omnigraph index status --target <base> --graph work --branch main --json                  # each one is `current`
```

**A new version with new kinds** goes into a base that holds rows, and changes none of them. Stop the server, run the `cluster apply` of step 2 on the same base with the new `graph` folder, and start it again.

**To change the rules later,** an admin sends them to the running server: `omnigraph cluster apply --target <server> --config graph`. It takes an HTTPS address, which the proxy does not serve to the outside. A new key, or one that you take away, needs a restart. Details: `awork/graph/policies/graph.policy.yaml`.

## Export and restore

```bash
AWORK_URL=http://127.0.0.1:8080 AWORK_EXPORT_KEY_FILE=<key of act-export> AWORK_EXPORT_RECIPIENTS_FILE=<public age lines> ./export.sh <new.jsonl.gz.age>
AWORK_ADMIN=act-admin-ana AWORK_RESTORE_IDENTITY_FILE=<one private age key> ./restore.sh <file.jsonl.gz.age> <empty base>
```

The export is encrypted for the holders that you name. Each holder makes a key with `age-keygen -pq=false -o <file>`, and gives away its public line only. The restore goes into the empty base of step 2, with no server on it. The head of each script says the rest, and what an export does not hold.

## Limits

- The server checks which actions a person's key may do. That only the holder of a Task changes it is a rule of the program, not of the server. All holders of a key trust each other.
- **A command that writes more than one time can stop in the middle,** when the Task gets another holder at that moment. What is written stays. Example: `awork wait` on two things can leave one of the two links; the new holder can remove it with `awork free`.
- **The folder of the base grows with each write,** by about 0.4 MB (120 notes: 53 MB), and gives nothing back. An export and a restore into a new base makes it small again.
- **A key leaves the server only at a restart.** Its rights leave at once, with the rules.
- **An export is made in memory,** and the server makes one at a time.
- **After a load that the engine refuses, the base stays locked.** Make a new one.
- **The rows are not encrypted in the folder of the base.** Who can read that folder can read all.

## Tests

```bash
npm ci
npm run typecheck
npm test            # the four sets, one after the other: about four minutes
```

Each test makes a throwaway base under `/var/tmp`, with a server on a local port. With a version manager, run them through it, so that the real programs are on the PATH.
