-- Part 4: Widen encrypted medical fields to TEXT
-- AES-256-GCM output (base64) is longer than VARCHAR(255)

USE healthcare_db;

ALTER TABLE medical_records
    MODIFY COLUMN disease           TEXT NULL,
    MODIFY COLUMN treatment         TEXT NULL,
    MODIFY COLUMN medicine          TEXT NULL,
    MODIFY COLUMN treatment_duration TEXT NULL;
