/** The exit codes of `awork` and its help. */

export const EXIT_OK = 0;
export const EXIT_ERROR = 1;
export const EXIT_USAGE = 2;
/** The base cannot be reached: a caller knows nothing then, and must not guess. */
export const EXIT_UNREACHABLE = 3;

export const UNREACHABLE_MESSAGE =
  'awork: the base of the work cannot be reached (check AWORK_URL and AWORK_KEY). Nothing is known: do not guess.';
/** For a base that was asked: a block has no form of its own that the program could know. */
export const MAYBE_BLOCKED =
  'If a key of yours was refused several times before this, your address may be blocked for 15 minutes.';

export const HELP = `awork: the shared base of the work. Your key says which person you are.

Read
  awork --area <area> | --all | --active | --urgent | --done <day|today|yesterday>
  awork <slug>                         one Project, Task, decision or idea
  awork new [--since <mark>]           at the start of each turn: what waits for you, and what is new
  awork needs [<person>]               what waits for a person (you, when no other is named)
  awork find "<words>" [--open]        Tasks with these words in the title
  awork ideas --area <area> | --project <project>
  awork goals [--area <area>] [--all]  |  awork for <goal>
  awork stale [--area <area>] [--days <N>]
  awork item <slug>                    one thing as JSON, for a program
  awork me                             whose key this is

Write (on a Task or a Project that is there: only the key of its holder)
  awork project add --area <area> "<name>" [--owner <person>] [--outcome "<what done looks like>"]
  awork add (--project <project> | --area <area>) "<what>" [--owner <person>] [--for <person>]
  awork next <task>                    everybody else: awork propose-next <task>
  awork start <task> [--take-over]     one time; --take-over: from an agent that ended
  awork note <task> "<one line>"       a line on a Task of any person, with any key
  awork set <task|project> --owner <person>    its holder hands it over
        ... --by-decision <decision>   any key: a decision of two that gives it to that person
  awork set <task|project> --hosted yes|no     its holder, who also holds the hosted service:
                                       no decision moves it then (also: add --hosted)
  awork step <task> "<title>"          one step in its plan
  awork text <task|project> --body-file <file>
  awork wait <task|project> --on <thing|person> --why "<words>"  |  awork free <task|project>
  awork done <task> --proof <link>     |  awork done <project>
  awork set <task> [--due <day>] [--kind <kind>] [--for <person>|agent] [--project <project>]
  awork urgent <task|project> --said "<words>"  |  awork drop <task|project> --why "<words>"
  awork pause|resume <project|area> --why "<words>"
  awork idea add (--project <project> | --area <area>) "<idea>" --where "<where>"
  awork goal add|link|unlink|drop ...

Decide
  awork propose --part product ...     your yes; it binds when a second person confirms it
                                       --body-file <file>: Why, Plan, With a no
                                       --move-to <person>: it gives the Task or Project to them
  awork confirm <proposal>             the yes of another person
  awork refuse <proposal> --said "<words>"
  awork decide --part hosted ...       only the person who holds the hosted service
  awork decide --part team ...         a choice inside the work of your own team

What is known of a product (any key; run it in a clone of the repository)
  awork parts                          its parts, and which part uses which
  awork part <part>                    one part, and the facts about it
  awork facts [--part <part>] [--to-check]    --to-check: their lines are no longer in the file
  awork fact add "<one sentence>" --about <part> --file <path> --lines <12-14>
                                       the lines prove it: awork copies them at their commit
  awork fact still|drop <fact> ...     after a look: it is still true, with new lines, or it is not
  awork part add|set|uses|note ...     |  awork snap add --for <idea|decision> ...
  Only what all persons of this base may read. No open fault of security.

A <person> is per-<x> or <x>. Each verb without its arguments prints its full usage.
--json prints JSON. Exit: 0 done, 1 refused, 2 wrong usage, 3 the base cannot be reached.`;
