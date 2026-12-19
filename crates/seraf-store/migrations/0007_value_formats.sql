-- Seraf database schema, migration 0007: value formats (ADR 0026). Every version of a value has a
-- format: Text (1), Multiline (2) or File (3). Existing rows become Text through the default, with
-- no line count: no value is rewritten or re-encrypted. The format and the file name are bound into
-- the encryption context of Multiline and File values (ADR 0015 as amended by ADR 0026); a Text
-- context is unchanged. line_count is display data and is not authenticated.

ALTER TABLE variable_versions ADD COLUMN format INTEGER NOT NULL DEFAULT 1
    CHECK (format IN (1, 2, 3));
ALTER TABLE variable_versions ADD COLUMN file_name TEXT
    CHECK (file_name IS NULL OR (format = 3 AND length(CAST(file_name AS BLOB)) BETWEEN 1 AND 128));
ALTER TABLE variable_versions ADD COLUMN line_count INTEGER
    CHECK (line_count IS NULL OR line_count >= 0);
