-- Choose each stored mail thread's state pointers again: before this version the
-- service took an ask of several questions (v 3) and its answer for ordinary
-- mail. The native backfill of migration 023 reads the threads in batches
-- before readiness (aweb/migrations/mail_thread_state_evidence.py).
UPDATE {{tables.mail_thread_state_backfill}} SET done = false, conversation_after = NULL;
