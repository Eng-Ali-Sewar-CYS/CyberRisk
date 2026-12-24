import hashlib
import hmac
import secrets
import sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
 id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL COLLATE NOCASE,
 password TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','analyst','viewer')),
 created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
 signature TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 csrf TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS login_attempts(
 ip TEXT NOT NULL, ts INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS login_ip_time ON login_attempts(ip,ts);
CREATE TABLE IF NOT EXISTS assets(
 id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
 type TEXT NOT NULL, owner TEXT NOT NULL, criticality INTEGER NOT NULL CHECK(criticality BETWEEN 1 AND 5),
 exposed INTEGER NOT NULL CHECK(exposed IN (0,1)), notes TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings(
 id INTEGER PRIMARY KEY, asset_id INTEGER NOT NULL REFERENCES assets(id),
 reference TEXT NOT NULL COLLATE NOCASE, title TEXT NOT NULL, base_score REAL NOT NULL CHECK(base_score BETWEEN 0 AND 10),
 exploited INTEGER NOT NULL CHECK(exploited IN (0,1)), evidence TEXT NOT NULL, remediation TEXT NOT NULL,
 assignee TEXT NOT NULL, due TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','in_progress','resolved','accepted')),
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(asset_id,reference));
CREATE INDEX IF NOT EXISTS findings_due ON findings(status,due);
CREATE TABLE IF NOT EXISTS history(
 id INTEGER PRIMARY KEY, finding_id INTEGER NOT NULL REFERENCES findings(id),
 actor TEXT NOT NULL, action TEXT NOT NULL, note TEXT NOT NULL, timestamp TEXT NOT NULL);
CREATE VIEW IF NOT EXISTS risk_register AS
 SELECT f.*, a.name AS asset, a.criticality, a.exposed, a.owner AS asset_owner,
 round(min(10, f.base_score*0.6 + a.criticality*0.6 + a.exposed*0.5 + f.exploited*0.5), 1) AS risk
 FROM findings f JOIN assets a ON a.id=f.asset_id;
CREATE TABLE IF NOT EXISTS audit(
 id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, actor TEXT NOT NULL,
 action TEXT NOT NULL, detail TEXT NOT NULL);
"""

def utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def connect(path):
    c = sqlite3.connect(path, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA busy_timeout=10000")
    return c

def init(path):
    c = connect(path)
    try:
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript(SCHEMA)
        c.commit()
    finally:
        c.close()

def hash_secret(secret):
    return hashlib.sha256(secret.encode()).hexdigest()

def hash_password(password):
    salt = secrets.token_hex(16)
    value = hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt),600000).hex()
    return f"pbkdf2_sha256$600000${salt}${value}"

def verify_password(password, encoded):
    try:
        _, rounds, salt, expected = encoded.split("$")
        actual = hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt),int(rounds)).hex()
        return hmac.compare_digest(actual,expected)
    except (ValueError, TypeError):
        return False

def audit(c, actor, action, detail):
    c.execute("INSERT INTO audit(timestamp,actor,action,detail) VALUES(?,?,?,?)",
              (utc(),actor,action,detail))

def rows(c, sql, args=()):
    return [dict(r) for r in c.execute(sql,args)]
