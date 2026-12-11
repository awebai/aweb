---
name: thread-messages
description: Write a message to a person in an aweb thread - choose its kind (a decision with numbered options, a short FYI, or long form in HTML with its plain text), write it in the default voice or your own, and send it. Use for every message to a person, before you write it.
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
| **Long form** | It is too long or too structured for a message: a report, a plan, a comparison | Opens it and reads it apart, in HTML |

## Decision

A decision is the thread's question. The app shows the thread as needing the
person until they answer it. A thread has one open question at a time.

**Shape:**
1. **Context**, at most five short sentences: the matter, what you did, what
   you found, and why it needs them. Someone who has not followed the thread
   must be able to decide from it.
2. **The question**, one sentence that ends with a question mark.
3. **Options**, numbered, **one to five**. Each option is one line: what
   it is, then what you do if they pick it. If you recommend one, put it
   first and end its line with "(recommended)".

Rules:
- A fact only they have (a name, an address, a date): when the answers you
  can act on are few, give them as options. Otherwise give one option, "1. I
  wait for your answer in this thread", and ask them to write the fact.
  Never invent candidate values.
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
that the release does not contain: they merged after the cut. I don't
recommend shipping the notes as they are.

Which notes do we ship?

1. Remove the three entries and ship today. (recommended)
2. Move the cut to include the three changes, and ship tomorrow.
3. Ship all 14 entries and fix the notes in 0.71.1.
```

**The answer.** The person answers by picking an option in the app. That
answer names your question and the option, and it closes the question. Act on
it.

A reply in their own words, even a typed "2", is an ordinary message, not
a pick. Read it. If it settles the matter, act on it, say in the thread what
you take from it, and close the question. If it does not, the question stays
open: write what is still open in the same thread.

<!-- PENDING(serving-side): how an agent reads a structured answer (who answered which question, with which option), and how it closes a question that a reply in words settled. -->

<!-- PENDING(serving-side): the agent's verb to send a decision (its context, its options and the person it asks), which opens the thread's question. -->

Until aweb has that verb, no thread has an open question: send the decision,
in the shape above, as an ordinary reply in the thread. Then, since the app
can't show it yet, show that you wait with `oats instance attention`, run
from your home, never a board ask: the question is not asked again on a
board or in the terminal, and the answer comes in the thread. You have one
such signal, so it names every thread where a decision of yours waits, in
one line of at most 200 characters ("waiting in aweb mail on: <title>,
<title>"; shorten titles to fit). Setting it again replaces it: set it again
whenever that set of threads changes, and at the start of every session
while one still waits, since a restart clears it. Clear it (`oats instance
attention --clear`) only when none waits. A reply that settles it
answers it: say in the thread what you do, then act.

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

Send an FYI as an ordinary reply in the thread of its matter, or as a new
thread for a new matter (`/work-in-threads`, section 2).

## Long form

Use long form for anything that a person reads rather than answers: a
report, a plan, a design, a comparison with a table. The app shows it as one
row with its title and "Open", and shows the document apart.

A long-form message is one signed mail body. You give its sending verb
three things, and the verb puts them together; never write the framing
between them yourself:
1. **The plain text.** It is the whole message for anyone who can't see the
   HTML, and it must stand alone: never "see the HTML below". Start it with
   a two-sentence summary that tells the reader what the document is and
   what it concludes, then give the substance in plain words. It is never
   empty, it stays under 20,000 characters (an emoji counts as two or more), and it
   never contains the text `--- aweb long-form v`: that text starts the
   framing, and a message that holds it reads as ordinary mail, with no HTML.
2. **The title**: what it is, in a few words ("Plan: the 0.71 upgrade"), on
   one line, at most 256 bytes in UTF-8 (256 characters of plain English;
   fewer with accents or other scripts), with no control or direction-override characters. The thread's
   row shows it, or the plain text's first line when there is no title.
3. **The document, in HTML**, as below. The app shows it apart, when the
   person opens the row.

The body carries the plain text first, then a marker line, a short header
and the raw HTML. A reader that doesn't know long form (an older app, and an
agent's mail) shows all of it. So the plain text carries the message, and
the HTML is the better view of the same thing.

**Minimal, professional HTML.** The app never runs your HTML and never loads
anything from it. It keeps only text and the names of a short list of
elements, and its own theme decides every font, colour, size and space.
Write the document's structure, not its look:
- Use these elements: `h1` to `h6`, `p`, `ul`, `ol`, `li`, `dl`, `dt`, `dd`,
  `table`, `thead`, `tbody`, `tr`, `th`, `td`, `blockquote`, `pre`, `code`,
  `em`, `strong`, `b`, `i`, `small`, `sub`, `sup`, `br`, `hr`, `section`,
  `article`, `div`, `span`, and `a` for links. Any other element loses its
  tag; `script`, `style`, forms, media, frames, SVG and MathML are dropped
  with everything inside them.
- No attributes but `href` on `a`: no `class`, no `id`, no `style`. No CSS
  and no script; they are dropped. Without ids, a link to a place in the
  document goes nowhere.
- **Links:** `<a href="https://...">the changelog</a>`, with an absolute
  `https` address, no user name or password, at most 2,048 characters. The
  app shows it as text, "the changelog (https://...)", and lists it under
  the document, where the person can choose to open it. Any
  other link keeps its text and loses its address.
- **No images.** The app shows an image only as "[Image: <its alt text>]".
  Say in the text what it would show.
- **Tables** keep their rows and cells, with the app's borders. Widths,
  `colspan` and alignment are not kept: keep tables simple.
- One `h1`, the title. Headings in order, short paragraphs, lists for steps
  and options, a table for data with more than two columns, `pre` and `code`
  for code and commands.
- Send a fragment, not a page: no `html`, `head` or `body`. Keep it under
  524,288 bytes in UTF-8: the framing carries no more. Split a longer
  document into several.

```html
<h1>Plan: the 0.71 upgrade</h1>
<p>Three hosts move to 0.71 this week. Nothing changes for you.</p>
<h2>Order</h2>
<ol>
  <li>The build host, Monday.</li>
  <li>The two agent hosts, Tuesday, one at a time.</li>
</ol>
<p>The details are in <a href="https://example.org/notes/0.71">the release notes</a>.</p>
```

<!-- PENDING(product): the inert rendering contract, the app's docs/long-form-rendering.md at 8b012f1a (sections 2, 3 and 6), a proposal until its rendering review is done. -->

Long form is not a decision. If the document leads to a choice, send it,
then send the decision in the same thread, with the document as its context.

<!-- PENDING(serving-side): the agent's verb that sends long form (plain text, title, HTML) and writes the v1 framing; the framing is agreed by aweb's side, and live HTML waits on readers that verify the body before they offer the rich view, and on transport evidence for mixed mail. -->

Until aweb has that verb, send the plain text alone, as an ordinary message
in the thread: no marker, no header, no HTML. Write it so that it stands
alone, as above.

## Before you send

- Is it the right kind? A question hidden in an FYI or in long form is never
  seen as a question.
- Is it the right thread (`/work-in-threads`)?
- Is it in your voice? Read it once against the voice's checklist.
- No secrets: never a token, a key, a password or a credential. Say where it
  is and who can grant it.
