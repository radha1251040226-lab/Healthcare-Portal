-- Part 5: Email OTP + Admin Alerts + Requester tracking
USE healthcare_db;

-- Track which user made the access request
ALTER TABLE access_requests
    ADD COLUMN IF NOT EXISTS requester_user_id INT NULL,
    ADD COLUMN IF NOT EXISTS requester_email VARCHAR(255) NULL;

-- Admin alerts table
CREATE TABLE IF NOT EXISTS admin_alerts (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    alert_type    VARCHAR(100) NOT NULL,
    message       TEXT         NOT NULL,
    health_id     VARCHAR(50)  NULL,
    record_id     INT          NULL,
    performed_by  INT          NULL,
    is_read       TINYINT(1)   NOT NULL DEFAULT 0,
    created_at    TIMESTAMP    DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_alert_performer FOREIGN KEY (performed_by) REFERENCES users(id)
        ON DELETE SET NULL
);
