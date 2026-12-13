---
name: aweb-look-loop
description: The look loop for UI work, and its check command. Use before your first change to what a person sees in an app (a screen, a page, a plugin), each time the person says what to change after a look, and before you call the person to look again.
---

# The look loop

For a change that a person judges by how it looks and how it works. Their eyes
are the first review. So the wait between two of their looks is minutes, and
nothing slow stands before a look.

## The loop

1. **Run your branch live.** Run the app from your own tree, with hot reload,
   on a link that the person can open, and keep it running for the rounds.
   Your project's rules name the command.
2. **The person says what to change,** in the thread. Save their words to a
   file, word for word. Each point in them is one thing that the check looks
   for. Never your own summary of them. In the first round, their words are
   the request itself. Each point is also an item of the thread's view.
   After a look, an item is solved when the person says so, or when their
   answer does not name it again; a point that they name is open, or new.
3. **Change it, then check it,** before you call the person:

   ```bash
   node "$OATS_INSTANCE_HOME/.oats/modules/aweb.threads/bin/look-check.mjs" --url <the link> --words <the file>
   ```

   It takes a picture of the live page at three widths (390, 768 and 1280 px),
   and one fresh call of a small model compares the pictures with the words,
   point by point. That model sees the words and the pictures only, never your
   code or your reasoning: its verdict is not yours. It takes about 10 s.
   - `FAIL` (exit 1): fix what it names, and check again. The person hears
     nothing.
   - `PASS` (exit 0): call the person (step 4).
   - It could not check (exit 2): its one line says why. Fix that; do not call
     the person on your own word.

   More screens: repeat `--url`. Your project's own check (the layout
   measured, the keys walked) runs first when the project has one; give its
   pictures with `--shots <folder>`. What no picture can show (a key, a
   motion), say in your question as a thing to try.
4. **Call the person with a question,** in the thread:
   `aweb mail ask --conversation-id <conversation_id> --choice "It looks right" --choice "Change it" --body-file <f>`.
   The body: the link, what to try, and the check's first line. Their words
   in the answer are the next round. A builder that is not a thread (a
   developer) gives the link and the check's first line to the agent of the
   thread that it works for: that agent asks, and gives the person's answer
   back to it, word for word.
5. **The same builder makes every round.** It has the context, so it changes
   fast. During the rounds: no review, no wait for CI, no merge and no
   release. The person needs none of them to look.
6. **After "It looks right":** one review of the whole change, one CI run,
   one merge. The review makes the code good and keeps what the person
   approved: a finding that would change how it looks or works goes back to
   the person as a question. Stop the live app.

## The check command

`look-check.mjs --help` lists its options. It needs a browser on the machine
(`chromium` or `chrome` on `PATH`, or `AWEB_LOOK_BROWSER`) and a judge: by
default `claude` in print mode on its small model, with the Read tool only and
none of your identity. On another harness, set `AWEB_LOOK_JUDGE` to a command
that reads the prompt on stdin and prints the answer. With no browser or no
judge on the machine, tell the agent or the person that keeps your machine.
