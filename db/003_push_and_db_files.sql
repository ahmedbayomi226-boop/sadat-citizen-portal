-- Uploads can live in the database (free hosting has no disk) and Web Push subscriptions.
ALTER TABLE attachments ADD COLUMN data bytea, ALTER COLUMN storage_key DROP NOT NULL;
CREATE TABLE push_subscriptions(id bigserial PRIMARY KEY,user_id uuid NOT NULL REFERENCES users(id),endpoint text UNIQUE NOT NULL,p256dh text NOT NULL,auth text NOT NULL,created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX ON push_subscriptions(user_id);
