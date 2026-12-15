CREATE DATABASE IF NOT EXISTS cybershield_x CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE cybershield_x;

CREATE TABLE roles (
  id BIGINT UNSIGNED PRIMARY KEY AUTO_INCREMENT,
  name VARCHAR(40) NOT NULL UNIQUE,
  description VARCHAR(255) NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE users (
  id CHAR(32) PRIMARY KEY,
  name VARCHAR(80) NOT NULL,
  email VARCHAR(160) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  status ENUM('ACTIVE','DISABLED') NOT NULL DEFAULT 'ACTIVE',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_users_status (status)
);

CREATE TABLE user_roles (
  user_id CHAR(32) NOT NULL,
  role_id BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (user_id, role_id),
  CONSTRAINT fk_user_roles_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_user_roles_role FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
);

CREATE TABLE assets (
  id CHAR(32) PRIMARY KEY,
  owner_user_id CHAR(32) NOT NULL,
  kind ENUM('DOMAIN','URL','FILE','HOST','NETWORK') NOT NULL,
  identifier VARCHAR(2048) NOT NULL,
  environment VARCHAR(40) NOT NULL DEFAULT 'demo',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_assets_owner FOREIGN KEY (owner_user_id) REFERENCES users(id),
  INDEX idx_assets_identifier (identifier(191))
);

CREATE TABLE scan_jobs (
  id CHAR(32) PRIMARY KEY,
  asset_id CHAR(32) NULL,
  requested_by CHAR(32) NOT NULL,
  module_name VARCHAR(60) NOT NULL,
  status ENUM('QUEUED','RUNNING','COMPLETED','FAILED') NOT NULL DEFAULT 'QUEUED',
  started_at TIMESTAMP NULL,
  completed_at TIMESTAMP NULL,
  error_code VARCHAR(80) NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_scan_jobs_asset FOREIGN KEY (asset_id) REFERENCES assets(id),
  CONSTRAINT fk_scan_jobs_user FOREIGN KEY (requested_by) REFERENCES users(id),
  INDEX idx_scan_jobs_status (status, created_at)
);

CREATE TABLE scan_results (
  id CHAR(32) PRIMARY KEY,
  scan_job_id CHAR(32) NOT NULL,
  risk_score TINYINT UNSIGNED NOT NULL,
  severity ENUM('INFO','LOW','MEDIUM','HIGH','CRITICAL') NOT NULL,
  confidence DECIMAL(5,4) NOT NULL,
  summary TEXT NOT NULL,
  evidence_json JSON NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_scan_results_job FOREIGN KEY (scan_job_id) REFERENCES scan_jobs(id) ON DELETE CASCADE,
  INDEX idx_scan_results_severity (severity, created_at)
);

CREATE TABLE incidents (
  id CHAR(32) PRIMARY KEY,
  title VARCHAR(255) NOT NULL,
  severity ENUM('INFO','LOW','MEDIUM','HIGH','CRITICAL') NOT NULL,
  priority ENUM('P1','P2','P3','P4') NOT NULL,
  status ENUM('OPEN','INVESTIGATING','CONTAINED','RESOLVED','CLOSED') NOT NULL DEFAULT 'OPEN',
  assigned_to CHAR(32) NULL,
  resolution TEXT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_incidents_assignee FOREIGN KEY (assigned_to) REFERENCES users(id),
  INDEX idx_incidents_queue (status, severity, updated_at)
);

CREATE TABLE incident_updates (
  id CHAR(32) PRIMARY KEY,
  incident_id CHAR(32) NOT NULL,
  actor_user_id CHAR(32) NULL,
  message TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_incident_updates_incident FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE CASCADE,
  CONSTRAINT fk_incident_updates_actor FOREIGN KEY (actor_user_id) REFERENCES users(id),
  INDEX idx_incident_updates_timeline (incident_id, created_at)
);

CREATE TABLE reports (
  id CHAR(32) PRIMARY KEY,
  requested_by CHAR(32) NOT NULL,
  incident_id CHAR(32) NULL,
  scan_result_id CHAR(32) NULL,
  storage_key VARCHAR(255) NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_reports_user FOREIGN KEY (requested_by) REFERENCES users(id),
  CONSTRAINT fk_reports_incident FOREIGN KEY (incident_id) REFERENCES incidents(id),
  CONSTRAINT fk_reports_result FOREIGN KEY (scan_result_id) REFERENCES scan_results(id)
);

CREATE TABLE integrations (
  id BIGINT UNSIGNED PRIMARY KEY AUTO_INCREMENT,
  provider VARCHAR(80) NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT FALSE,
  secret_reference VARCHAR(255) NULL,
  config_json JSON NOT NULL,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

CREATE TABLE application_settings (
  setting_key VARCHAR(100) PRIMARY KEY,
  setting_value JSON NOT NULL,
  updated_by CHAR(32) NULL,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_settings_user FOREIGN KEY (updated_by) REFERENCES users(id)
);
