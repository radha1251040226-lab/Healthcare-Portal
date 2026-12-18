-- Part 3: Permission-based access + Audit Log
-- Run AFTER part2_medical_records_schema.sql

USE healthcare_db;

-- Add permission column to access_requests
ALTER TABLE access_requests
    ADD COLUMN IF NOT EXISTS permission ENUM('READ','WRITE','READ_WRITE') NOT NULL DEFAULT 'READ';

-- Audit log table
CREATE TABLE IF NOT EXISTS audit_log (
    id               INT AUTO_INCREMENT PRIMARY KEY,
    action           VARCHAR(100)  NOT NULL,
    performed_by     INT           NULL,
    target_health_id VARCHAR(50)   NULL,
    record_id        INT           NULL,
    details          TEXT          NULL,
    success          TINYINT(1)    NOT NULL DEFAULT 1,
    created_at       TIMESTAMP     DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_audit_user FOREIGN KEY (performed_by) REFERENCES users(id)
        ON DELETE SET NULL
);
