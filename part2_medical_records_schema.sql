-- Part 2 medical_records table for healthcare_db
-- Run this only if the table does not already exist.

USE healthcare_db;

CREATE TABLE IF NOT EXISTS medical_records (
    id INT AUTO_INCREMENT PRIMARY KEY,
    patient_id INT NOT NULL,
    hospital_id INT NULL,
    doctor_id INT NULL,
    record_type VARCHAR(100) NOT NULL,
    file_name VARCHAR(255) NOT NULL,
    file_path VARCHAR(500) NOT NULL,
    checkup_date DATE NULL,
    disease VARCHAR(150) NULL,
    treatment VARCHAR(255) NULL,
    medicine VARCHAR(255) NULL,
    treatment_duration VARCHAR(100) NULL,
    upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT fk_medical_patient
        FOREIGN KEY (patient_id) REFERENCES users(id),

    CONSTRAINT fk_medical_hospital
        FOREIGN KEY (hospital_id) REFERENCES users(id),

    CONSTRAINT fk_medical_doctor
        FOREIGN KEY (doctor_id) REFERENCES users(id)
);
