-- Phase 9: citizen satisfaction rating after a request is closed (1-5, optional comment).
ALTER TABLE requests ADD COLUMN rating smallint CHECK (rating BETWEEN 1 AND 5), ADD COLUMN rating_comment text, ADD COLUMN rated_at timestamptz;
