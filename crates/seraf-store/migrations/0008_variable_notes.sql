-- Seraf database schema, migration 0008: the note of a variable (ADR 0028). A note is optional text
-- that every signed-in user of the admin UI can read and no runner ever gets. It lives in a table of
-- its own so that the queries of the runner API never name it. The blob is sealed with the format
-- of ADR 0015 under a context of its own, `lp8("variable-note")`, which binds the scope, the ids
-- and the names but not the secured flag or a version. A cleared note keeps its row with a NULL
-- blob, so that its revision keeps counting up; the revision is plain data, used only to notice
-- that a form is out of date. Deleting the variable deletes the note. Existing databases get an
-- empty table: no value is rewritten.

CREATE TABLE variable_notes (
    variable_id INTEGER PRIMARY KEY REFERENCES variables (id) ON DELETE CASCADE,
    revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 4294967295),
    note_blob BLOB CHECK (note_blob IS NULL OR length(note_blob) <= 4096)    -- NULL: cleared
) STRICT;
