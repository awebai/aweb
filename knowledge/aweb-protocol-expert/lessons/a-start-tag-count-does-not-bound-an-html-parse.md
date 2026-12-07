---
type: Lesson
title: A start-tag count does not bound what an HTML parser builds
description: The WHATWG parser re-creates every open formatting element at each new block, so k formatting tags and m blocks build about k × m elements from k + m start tags; a renderer of untrusted HTML bounds the parse before parsing, with a cap on formatting start tags, and the review times that input in the built client.
tags: [lesson, html, parsing, untrusted-input, review, rendering]
timestamp: 2026-12-07
---

Found on 2026-12-07 in review of a long-form renderer for untrusted HTML. Its
proposal capped the total start-tag count before parsing (10,000) and limited
depth and element counts after parsing. Only measuring showed that this left
the parse itself unbounded.

# Why the count is not a bound

The HTML parsing algorithm's reconstruction of the active formatting elements
re-opens every formatting element still on the list whenever a new block
starts. The three-per-kind limit (the "Noah's Ark" clause) applies only to
elements with identical attributes, so distinct attributes defeat it. The input

    <p> + k × <b xN> (distinct N) + m × </p><p>t

has 1 + k + m start tags and builds about k × m elements.

# Measured

- Reproduced by the harvester with parse5 7.3.0 in Node: k = 100, m = 1,000
  (1,101 start tags) builds 101,104 elements; k = 1,000, m = 4,000 (5,001 start
  tags) builds 4,005,004 elements in about 0.4 s.
- Source's report, parse5 7: a 5,001-tag input of 41 KB built 6,005,004
  elements in 510 ms, and a 10,000-tag input exhausted a 4 GB heap during the
  parse.

# The rule for review

- Limits applied after parsing (depth flattening, element counts, tree
  pruning) come too late: the parse is the cost.
- The bound acts before parsing and bounds the product, for example a cap on
  the formatting start tags (a, b, big, code, em, font, i, nobr, s, small,
  strike, strong, tt, u), not only on all start tags.
- The evidence times this adversarial input through the built client's real
  parser, not a unit test of the limit.

The fix belongs in the renderer's code; this lesson is for reviewers of any
contract that renders untrusted or signed HTML, who will meet the same
"count the start tags" proposal.

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-bundle-entry, 2026-12-07; notes/start-tag-count-does-not-bound-html-parse.md.
