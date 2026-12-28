-- An older server finds its own backfill done, and does not read the threads in
-- its way any more. First of all: it waits here for a batch of that backfill, and
-- holds no lock that the batch needs.
UPDATE {{tables.mail_thread_state_backfill}} SET done = true WHERE singleton;
-- The mail of a thread that nobody has folded into its pointers and facts. The
-- database counts each mail, and only a server that knows them all takes it
-- back to 0, so mail of an older server is seen while a new version is deployed.
-- A stored thread starts at 0: no new server is ready before the backfill.
-- It has a file of its own: with the trigger, which is on messages, one transaction
-- would hold both tables, against a mail that starts a thread.
ALTER TABLE {{tables.conversations}} ADD COLUMN unfolded_mail integer NOT NULL DEFAULT 0;
