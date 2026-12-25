-- The domain whose registry holds a computer's ID: from the verified chain of
-- an agent that the computer started, and from the last report taken of it.
ALTER TABLE {{tables.agents}} ADD COLUMN answers_to_machine_domain text;
ALTER TABLE {{tables.machines}} ADD COLUMN domain text;
