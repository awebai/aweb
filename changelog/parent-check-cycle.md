- A parent that the client drops because it would close a loop (also a
  thread that names itself) no longer reads like a verified clear. In `aweb
  mail show` and `aweb mail threads --state`, the thread keeps its
  `parent_source_id`, and `parent_check` names the dropped parent line with
  the status `cycle`; the text says so in one line. The reader's rule: no
  parent and no `parent_check` is a verified clear; any `parent_check` is not
  a clear, and its status says why (`unavailable` or `cycle`). The refusals of
  `--parent` before a send (`parent_loop`, `parent_is_thread`) do not change.
