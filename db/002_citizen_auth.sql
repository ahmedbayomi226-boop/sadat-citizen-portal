-- Phase 2 (revised): citizens sign up with phone + password, no OTP/SMS.
ALTER TABLE users ADD COLUMN password_hash text, ADD COLUMN phone_verified bool NOT NULL DEFAULT false,
  ADD COLUMN failed_attempts int NOT NULL DEFAULT 0, ADD COLUMN locked_until timestamptz, ADD COLUMN token_version int NOT NULL DEFAULT 0;
ALTER TABLE users ADD CONSTRAINT citizen_needs_phone_pw CHECK (type<>'citizen' OR (phone IS NOT NULL AND password_hash IS NOT NULL));
