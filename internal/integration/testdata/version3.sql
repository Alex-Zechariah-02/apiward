-- A schema version 3 database as a version 3 gateway stored it: frozen test
-- data for the migration tests. Edit it only to model another version 3
-- state, never by regenerating it with current code.
PRAGMA foreign_keys=OFF;
BEGIN TRANSACTION;
CREATE TABLE deployment (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	installation TEXT NOT NULL CHECK (length(installation) = 32),
	mode TEXT NOT NULL CHECK (mode IN ('bootstrap_locked', 'normal', 'recovery_required')),
	recovery_episode TEXT CHECK (recovery_episode IS NULL OR length(recovery_episode) = 32),
	high_water INTEGER NOT NULL,
	CHECK (mode <> 'recovery_required' OR recovery_episode IS NOT NULL)
) STRICT;
INSERT INTO deployment VALUES(1,'eafbb50856ac2f3073b8a01881a8c8ec','normal',NULL,1797743289884);
CREATE TABLE revision (
	id INTEGER PRIMARY KEY,
	parent INTEGER REFERENCES revision (id),
	origin TEXT NOT NULL CHECK (origin IN ('genesis', 'recovery_base', 'membership', 'publish')),
	document BLOB NOT NULL CHECK (length(document) BETWEEN 1 AND 65536),
	checksum TEXT NOT NULL CHECK (length(checksum) = 64),
	actor TEXT NOT NULL,
	created_at INTEGER NOT NULL
) STRICT;
INSERT INTO revision VALUES(1,NULL,'genesis',x'7b22736368656d615f76657273696f6e223a342c2270726f66696c65223a22636f7265222c22757073747265616d73223a5b7b226964223a2241222c226469616c223a223132372e302e302e313a3631333139227d2c7b226964223a2242222c226469616c223a223132372e302e302e313a3631333230227d5d2c2261706973223a5b7b226964223a2261222c22757073747265616d223a2241227d2c7b226964223a2262222c22757073747265616d223a2242227d2c7b226964223a2264222c22757073747265616d223a2241227d5d2c226f7065726174696f6e73223a5b7b226964223a22726561642d61222c22617069223a2261222c226d6574686f64223a22474554222c22746172676574223a222f612f2a222c22616363657373223a22616c6c6f77222c2261757468223a227265717569726564227d2c7b226964223a2277726974652d61222c22617069223a2261222c226d6574686f64223a22504f5354222c22746172676574223a222f612f6974656d222c22616363657373223a22616c6c6f77222c2261757468223a227265717569726564222c22626f6479223a7b226d61785f6279746573223a313032342c22736368656d61223a7b2274797065223a226f626a656374222c226164646974696f6e616c50726f70657274696573223a747275657d7d7d2c7b226964223a2264656e696564222c22617069223a2264222c226d6574686f64223a22474554222c22746172676574223a222f64222c22616363657373223a2264656e79222c2261757468223a226e6f6e65227d2c7b226964223a22726561642d62222c22617069223a2262222c226d6574686f64223a22474554222c22746172676574223a222f622f2a222c22616363657373223a22616c6c6f77222c2261757468223a227265717569726564227d5d2c22726f6c6573223a5b7b226964223a22524541444552227d2c7b226964223a22575249544552227d5d2c227065726d697473223a5b7b22726f6c65223a22524541444552222c226f7065726174696f6e223a22726561642d61227d2c7b22726f6c65223a22575249544552222c226f7065726174696f6e223a22726561642d61227d2c7b22726f6c65223a22575249544552222c226f7065726174696f6e223a2277726974652d61227d2c7b22726f6c65223a22524541444552222c226f7065726174696f6e223a22726561642d62227d5d7d','3805846585addbf7ef09e54a31bc7971694aff0798a11452ed535bd5fdcfca46','seed',1797743289895);
CREATE TABLE base (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	confirmed INTEGER REFERENCES revision (id),
	provisional INTEGER REFERENCES revision (id),
	deadline INTEGER,
	CHECK ((provisional IS NULL) = (deadline IS NULL)),
	CHECK (provisional IS NULL OR confirmed IS NOT NULL)
) STRICT;
INSERT INTO base VALUES(1,1,NULL,NULL);
CREATE TABLE candidate (
	id INTEGER PRIMARY KEY,
	parent INTEGER REFERENCES revision (id),
	document BLOB NOT NULL CHECK (length(document) BETWEEN 1 AND 65536),
	checksum TEXT NOT NULL CHECK (length(checksum) = 64),
	deny_all INTEGER NOT NULL CHECK (deny_all IN (0, 1)),
	status TEXT NOT NULL CHECK (status IN ('validated', 'withdrawn', 'established', 'quarantined')),
	actor TEXT NOT NULL,
	created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE administrator (
	name TEXT PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 64),
	permissions INTEGER NOT NULL CHECK (permissions BETWEEN 1 AND 15),
	password TEXT NOT NULL CHECK (password LIKE '$argon2id$%'),
	status TEXT NOT NULL CHECK (status IN ('active', 'quarantined')),
	credential INTEGER NOT NULL CHECK (credential >= 1),
	updated_at INTEGER NOT NULL
) STRICT;
INSERT INTO administrator VALUES('harness',15,'$argon2id$v=19$m=19456,t=2,p=1$ydZothiX6vQaBEFlmyJ9Kg$tJQ2/DMeJ7avDoZHt4bp7j3kqSfV6wweCnfOqX8+6xA','active',1,1797743289925);
CREATE TABLE enrolment (
	administrator TEXT PRIMARY KEY CHECK (length(administrator) BETWEEN 1 AND 64),
	secret TEXT NOT NULL UNIQUE CHECK (length(secret) = 64),
	permissions INTEGER NOT NULL CHECK (permissions BETWEEN 1 AND 15),
	expires_at INTEGER NOT NULL,
	created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE transition (
	id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 256),
	kind TEXT NOT NULL,
	actor TEXT NOT NULL,
	target TEXT NOT NULL,
	expected INTEGER,
	digest TEXT NOT NULL,
	outcome TEXT NOT NULL CHECK (outcome IN ('committed', 'rejected')),
	reason TEXT NOT NULL,
	result_revision INTEGER REFERENCES revision (id),
	result_candidate INTEGER REFERENCES candidate (id),
	committed_at INTEGER NOT NULL,
	published_at INTEGER,
	published_by TEXT,
	audited_at INTEGER,
	CHECK ((outcome = 'committed') = (reason = '')),
	CHECK (outcome = 'committed' OR (result_revision IS NULL AND result_candidate IS NULL AND published_at IS NULL))
) STRICT;
INSERT INTO transition VALUES('admin:harness:version3-grant-00001','tpo.create','harness','override',1,'version3-grant','committed','',NULL,NULL,1797736089930,1797736089930,'publisher',1797736089930);
INSERT INTO transition VALUES('admin:harness:version3-revoke-0001','tpo.revoke','harness','override 1',NULL,'b4731a5424628133e8b1a49a5881ed6f286cebbd462e5dbb6b88a7df760242ec','committed','',NULL,NULL,1797736149930,1797736149930,'publisher',1797736149930);
INSERT INTO transition VALUES('admin:harness:version3-close-00001','tpo.create','harness','override',1,'version3-close','committed','',NULL,NULL,1797736089930,1797736089930,'publisher',1797736089930);
INSERT INTO transition VALUES('auto-expire:2','tpo.expire','controller','override 2',NULL,'auto-expire:2','committed','',NULL,NULL,1797736149930,1797736149930,'publisher',1797736149930);
INSERT INTO transition VALUES('admin:harness:version3-limit-00001','tpo.create','harness','override',1,'version3-limit','committed','',NULL,NULL,1797736089930,1797736089930,'publisher',1797736089930);
INSERT INTO transition VALUES('operator:restore:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee','operator.restore','operator','older.db',NULL,'version3-restore','committed','',NULL,NULL,1797736209930,1797736209930,'publisher',1797736209930);
INSERT INTO transition VALUES('admin:harness:version3-grant-00002','tpo.create','harness','override',1,'c85bbc44373a728717c2ae528092cd4101b4571709e9bbfeb1a101e53de1ad54','committed','',NULL,NULL,1797739629930,1797739629930,'publisher',1797739629930);
CREATE TABLE activation (
	revision INTEGER PRIMARY KEY REFERENCES revision (id),
	candidate INTEGER NOT NULL UNIQUE REFERENCES candidate (id),
	rollback_target INTEGER NOT NULL REFERENCES revision (id),
	deadline INTEGER NOT NULL,
	activated_at INTEGER NOT NULL,
	actor TEXT NOT NULL,
	disposition TEXT CHECK (disposition IN ('confirmed', 'rolled_back', 'timed_out', 'quarantined')),
	resolved_at INTEGER,
	resolved_by TEXT,
	resolution TEXT REFERENCES transition (id) DEFERRABLE INITIALLY DEFERRED,
	CHECK (rollback_target < revision),
	CHECK (deadline > activated_at),
	CHECK ((disposition IS NULL) = (resolved_at IS NULL)),
	CHECK ((disposition IS NULL) = (resolved_by IS NULL)),
	CHECK ((disposition IS NULL) = (resolution IS NULL))
) STRICT;
CREATE TABLE override (
	id INTEGER PRIMARY KEY,
	type TEXT NOT NULL CHECK (type IN ('exception', 'containment')),
	control TEXT NOT NULL CHECK (control IN ('permit', 'rate', 'operation')),
	operation TEXT NOT NULL CHECK (length(operation) BETWEEN 1 AND 64),
	role TEXT CHECK (role IS NULL OR length(role) BETWEEN 1 AND 64),
	count INTEGER CHECK (count IS NULL OR count BETWEEN 1 AND 1000000),
	target TEXT NOT NULL,
	base INTEGER NOT NULL REFERENCES revision (id),
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	actor TEXT NOT NULL,
	creation TEXT NOT NULL UNIQUE REFERENCES transition (id) DEFERRABLE INITIALLY DEFERRED,
	status TEXT NOT NULL CHECK (status IN ('active', 'revoked', 'expired', 'quarantined')),
	resolved_at INTEGER,
	resolved_by TEXT,
	resolution TEXT UNIQUE REFERENCES transition (id) DEFERRABLE INITIALLY DEFERRED,
	CHECK ((control = 'permit') = (role IS NOT NULL)),
	CHECK ((control = 'rate') = (count IS NOT NULL)),
	CHECK (control <> 'operation' OR type = 'containment'),
	CHECK (target = control || ':' || CASE WHEN role IS NULL THEN '' ELSE role || ':' END || operation),
	CHECK (expires_at > created_at),
	CHECK ((status = 'active') = (resolved_at IS NULL)),
	CHECK ((status = 'active') = (resolved_by IS NULL)),
	CHECK ((status = 'active') = (resolution IS NULL))
) STRICT;
INSERT INTO override VALUES(1,'exception','permit','write-a','READER',NULL,'permit:READER:write-a',1,1797736089930,1797736689930,'harness','admin:harness:version3-grant-00001','revoked',1797736149930,'harness','admin:harness:version3-revoke-0001');
INSERT INTO override VALUES(2,'containment','operation','read-b',NULL,NULL,'operation:read-b',1,1797736089930,1797736149930,'harness','admin:harness:version3-close-00001','expired',1797736149930,'controller','auto-expire:2');
INSERT INTO override VALUES(3,'containment','permit','read-a','READER',NULL,'permit:READER:read-a',1,1797736089930,1797746889930,'harness','admin:harness:version3-limit-00001','quarantined',1797736209930,'operator','operator:restore:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee');
INSERT INTO override VALUES(4,'exception','permit','write-a','READER',NULL,'permit:READER:write-a',1,1797739629930,1797743229930,'harness','admin:harness:version3-grant-00002','active',NULL,NULL,NULL);
CREATE TRIGGER activation_fixed BEFORE UPDATE OF revision, candidate, rollback_target, deadline, activated_at, actor ON activation
BEGIN SELECT RAISE(ABORT, 'an activation record cannot change'); END;
CREATE TRIGGER activation_final BEFORE UPDATE ON activation WHEN OLD.disposition IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'an activation has exactly one final disposition'); END;
CREATE TRIGGER activation_kept BEFORE DELETE ON activation
BEGIN SELECT RAISE(ABORT, 'activation history is kept'); END;
CREATE TRIGGER base_provisional BEFORE UPDATE ON base WHEN NEW.provisional IS NOT NULL AND NOT EXISTS (
	SELECT 1 FROM activation WHERE revision = NEW.provisional AND deadline = NEW.deadline
		AND rollback_target = NEW.confirmed AND disposition IS NULL)
BEGIN SELECT RAISE(ABORT, 'a provisional base needs its unresolved activation'); END;
CREATE TRIGGER override_fixed BEFORE UPDATE OF id, type, control, operation, role, count, target, base, created_at, expires_at, actor, creation ON override
BEGIN SELECT RAISE(ABORT, 'an override cannot change'); END;
CREATE TRIGGER override_final BEFORE UPDATE ON override WHEN OLD.status <> 'active'
BEGIN SELECT RAISE(ABORT, 'an override has exactly one final disposition'); END;
CREATE TRIGGER override_kept BEFORE DELETE ON override
BEGIN SELECT RAISE(ABORT, 'override history is kept'); END;
CREATE UNIQUE INDEX activation_unresolved ON activation ((disposition IS NULL)) WHERE disposition IS NULL;
CREATE UNIQUE INDEX override_active_target ON override (target) WHERE status = 'active';
COMMIT;
PRAGMA user_version = 3;
