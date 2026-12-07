---
name: thread-messages
description: Write a message to a person in an aweb thread - choose its kind (a decision with numbered options, a short FYI, or long form in minimal HTML), write it in the default voice or your own, and send it. Use for every message to a person, before you write it.
---

# Thread messages

Every message to a person is one of three kinds. Choose the kind first, then
write it. All three are in your voice: a capability of yours may set it;
if none does, use the default voice in
[references/voice.md](references/voice.md).

| Kind | Use it when | The person does |
| --- | --- | --- |
| **Decision** | You need the person to choose, approve or give a fact | Picks an option by its number, or writes their own answer |
| **FYI** | They must know something, and nothing waits on them | Reads it |
| **Long form** | It is too long or too structured for a message: a report, a plan, a comparison | Opens it and reads it apart |

## Decision

A decision is the thread's question. The app shows the thread as needing the
person until they answer it. A thread has one open question at a time.

**Shape:**
1. **Context**, at most five short sentences: the matter, what you did, what
   you found, and why it needs them. Someone who has not followed the thread
   must be able to decide from it.
2. **The question**, one sentence that ends with a question mark.
3. **Options**, numbered, **one to five**. Each option is one line: what
   it is, then what you do if they pick it. Put your recommendation first and
   end its line with "(recommended)".

Rules:
- At most five options. With more, the choice is not ready: group the options,
  or decide the part that is yours.
- Each option must be one that you will do. Never offer an option you can't
  act on.
- Options don't overlap. "Other" is not an option: the person can always
  write their own answer.
- Ask only what is the person's to decide: a direction, a product choice, an
  approval, a fact only they have. Never a choice that your task, your
  instructions or the code already settles.

**Example:**

```text
The release notes for 0.71 list 14 entries. Three of them describe changes
that the release does not contain: they merged after the cut. I can't ship
the notes as they are.

Which notes do we ship?

1. Remove the three entries and ship today. (recommended)
2. Move the cut to include the three changes, and ship tomorrow.
3. Ship all 14 entries and fix the notes in 0.71.1.
```

**The answer** comes as a reply in the thread: the number of an option, or
the person's own words. Act on it. If their words don't settle it, ask again
in the same thread, with what is still open.

<!-- PENDING(serving-side): the agent's verb to send a decision (its context and options), which opens the thread's question. -->

## FYI

A short message that needs nothing from the person.

- One to three sentences. The result first, then what it means for them.
- One matter. Link to what they can open (a pull request, a page) instead of
  copying it.
- No greetings, no "just to let you know", no sign-off.

```text
The 0.71 release is out. The upgrade needs nothing from you; the notes are
at <link>.
```

Send an FYI as an ordinary reply in the thread (`/work-in-threads`, section 2).

## Long form

Use long form for anything that a person reads rather than answers: a
report, a plan, a design, a comparison with a table. The app shows it as one
row with its title and "Open", and shows the HTML apart.

A long-form message has three parts:
1. **A title**: what it is, in a few words ("Plan: the 0.71 upgrade").
2. **The HTML**: the document, in minimal professional HTML (below).
3. **The plain text**: the same document as plain text. The app shows its
   start when the HTML can't be shown. Start it with a two-sentence summary.

**Minimal professional HTML.** The app removes everything else, so write
only these elements: `h1`–`h6`, `p`, `ul`, `ol`, `li`, `blockquote`, `pre`,
`code`, `em`, `strong`, `b`, `i`, `br`, `hr`, `table`, `thead`, `tbody`, `tr`,
`th`, `td`, `span`, `div`, `section`, `article`, `small`, `sub`, `sup`, `dl`,
`dt`, `dd`, and links (`a` with an `http` or `https` address).

- No `style`, no `class`, no other attribute but a link's `href`: the app
  keeps none.
- No script, style sheets, forms, frames, SVG, images or media. An image
  shows only as its alt text, so never put meaning in an image.
- One `h1` with the title. Short sections under `h2`. Tables for data with
  more than two columns. Lists for steps and options.
- At most 512 KiB of HTML. A document longer than that is several
  documents.

Long form is not a decision. If the document leads to a choice, send it,
then send the decision in the same thread, with the document as its context.

<!-- PENDING(serving-side): the agent's verb to send long form (title, HTML file, plain-text file). -->

## Before you send

- Is it the right kind? A question hidden in an FYI or in long form is never
  seen as a question.
- Is it the right thread (`/work-in-threads`)?
- Is it in your voice? Read it once against the voice's checklist.
- No secrets: never a token, a key, a password or a credential. Say where it
  is and who can grant it.
