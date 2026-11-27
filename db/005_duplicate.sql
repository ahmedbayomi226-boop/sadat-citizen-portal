-- Phase 12: staff can flag a request as a duplicate of another (no status change, no deletion).
ALTER TABLE requests ADD COLUMN duplicate_of uuid REFERENCES requests(id);
