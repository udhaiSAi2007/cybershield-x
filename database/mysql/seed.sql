USE cybershield_x;
INSERT INTO roles (name, description) VALUES
  ('ADMIN', 'Manage users, integrations, and application settings'),
  ('ANALYST', 'Investigate findings and manage incidents'),
  ('VIEWER', 'Read-only access to authorized security data')
ON DUPLICATE KEY UPDATE description = VALUES(description);
INSERT INTO application_settings (setting_key, setting_value)
VALUES ('risk_engine', JSON_OBJECT('criticalThreshold', 85, 'incidentThreshold', 65, 'duplicateWindowHours', 24))
ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value);
