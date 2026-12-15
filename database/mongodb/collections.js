// Run with mongosh against the cybershield_x database.
use('cybershield_x');

db.createCollection('security_events', {
  validator: { $jsonSchema: { bsonType: 'object', required: ['event_id', 'source_module', 'event_type', 'target', 'severity', 'confidence', 'risk_score', 'timestamp'], properties: {
    event_id: { bsonType: 'string' }, source_module: { bsonType: 'string' }, event_type: { bsonType: 'string' }, target: { bsonType: 'string' }, severity: { enum: ['info', 'low', 'medium', 'high', 'critical'] }, confidence: { bsonType: 'double', minimum: 0, maximum: 1 }, risk_score: { bsonType: 'int', minimum: 0, maximum: 100 }, evidence: { bsonType: 'array' }, timestamp: { bsonType: 'date' }
  } } }, validationLevel: 'moderate' });
db.security_events.createIndex({ event_id: 1 }, { unique: true });
db.security_events.createIndex({ target: 1, timestamp: -1 });
db.security_events.createIndex({ source_module: 1, severity: 1, timestamp: -1 });

db.createCollection('threat_indicators');
db.threat_indicators.createIndex({ type: 1, value: 1 }, { unique: true });
db.threat_indicators.createIndex({ relationships: 1 });

db.createCollection('activity_logs');
db.activity_logs.createIndex({ actor_id: 1, timestamp: -1 });
db.activity_logs.createIndex({ action: 1, timestamp: -1 });

db.createCollection('analysis_history');
db.analysis_history.createIndex({ event_id: 1, created_at: -1 });
