-- Stories take events and newsworthiness from primary sources only, so the model's guess of what a
-- post reports was stored but never read.
ALTER TABLE publication_claims DROP COLUMN is_new_information, DROP COLUMN event_type;
