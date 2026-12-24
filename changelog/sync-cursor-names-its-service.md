- The `synced` cursor of `aweb mail sync` belongs to the person, the team and
  now the service too (`s4.`). A start with a cursor of the team's service of
  before is a `replay`: every thread, whole. Before, the sync took it, and mail
  of the new service that was older than the cursor had no line. The cursors that
  a program already has (`s3.` and `s1.`) stay valid, so the update asks for no
  new read of the whole mail. An older client does not take an `s4.` cursor, and
  reads everything again.
