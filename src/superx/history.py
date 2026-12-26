"""History of all scans in a small SQLite database.

scans    one row for each scan: counts and score, or the error if the cluster was not reachable
issues   one row for each problem, from the first time it was seen until it was gone
reports  the findings of a scan. Scans with the same issues share one report.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import zlib
from pathlib import Path

LEVELS = ("critical", "high", "medium", "low", "info")
SCHEMA = """
CREATE TABLE IF NOT EXISTS scans(
  id INTEGER PRIMARY KEY, cluster TEXT NOT NULL, ts REAL NOT NULL, ok INTEGER NOT NULL, error TEXT, score INTEGER,
  critical INTEGER, high INTEGER, medium INTEGER, low INTEGER, info INTEGER, objects TEXT, report TEXT);
CREATE INDEX IF NOT EXISTS scans_by_time ON scans(cluster, ts);
CREATE TABLE IF NOT EXISTS reports(hash TEXT PRIMARY KEY, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS issues(
  id INTEGER PRIMARY KEY, cluster TEXT NOT NULL, fingerprint TEXT NOT NULL, check_id TEXT, severity TEXT, target TEXT, namespace TEXT,
  summary TEXT, first_seen REAL NOT NULL, last_seen REAL NOT NULL, resolved REAL);
CREATE INDEX IF NOT EXISTS issues_open ON issues(cluster, resolved);
"""


def fingerprint(finding) -> str:
    return hashlib.sha256("|".join((finding.id, finding.key, finding.group)).encode()).hexdigest()[:20]


def score(findings) -> int:
    """100 = no problems. It falls with each root cause and never quite reaches 0, so that every repair is visible.

    Only root causes count, so one broken Pod is not counted again for its Service and Deployment.
    """
    points = {"CRITICAL": 25, "HIGH": 8, "MEDIUM": 3, "LOW": 1, "INFO": 0}
    lost = sum(points[str(f.severity)] for f in findings if not f.caused_by and f.knowledge.area not in ("BP", "EVT"))
    return round(100 * 40 / (40 + lost))


class History:
    def __init__(self, path):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            Path(self.path).touch(mode=0o600)  # names, events and log lines are nobody else's business
        self.lock = threading.Lock()
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self.lock, self.db:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.executescript(SCHEMA)

    def close(self):
        with self.lock:
            self.db.close()

    def record(self, cluster: str, ts: float, report) -> int:
        """Store a successful scan. Opens new issues, and closes the ones that are gone."""
        data = json.dumps([f.to_dict() for f in report.findings], sort_keys=True).encode()
        # Evidence contains ages such as "3m ago" and differs in every scan. A report is stored again only when the issues change.
        digest = hashlib.sha256(json.dumps([cluster, sorted((fingerprint(f), str(f.severity)) for f in report.findings)]).encode()).hexdigest()
        counts = {k.lower(): v for k, v in report.by_severity().items()}
        with self.lock, self.db:
            self.db.execute("INSERT OR IGNORE INTO reports VALUES(?,?)", (digest, zlib.compress(data)))
            row = self.db.execute(
                "INSERT INTO scans(cluster,ts,ok,score,critical,high,medium,low,info,objects,report) VALUES(?,?,1,?,?,?,?,?,?,?,?)",
                (cluster, ts, score(report.findings), *(counts[x] for x in LEVELS), json.dumps(report.counts), digest))
            still_open = {r["fingerprint"]: r for r in self.db.execute(
                "SELECT id, fingerprint, check_id FROM issues WHERE cluster=? AND resolved IS NULL", (cluster,))}
            seen = set()
            for finding in report.findings:
                mark = fingerprint(finding)
                if mark in seen:
                    continue
                seen.add(mark)
                if mark in still_open:
                    self.db.execute("UPDATE issues SET last_seen=?, severity=?, summary=? WHERE id=?",
                                    (ts, str(finding.severity), finding.summary, still_open[mark]["id"]))
                else:
                    self.db.execute(
                        "INSERT INTO issues(cluster,fingerprint,check_id,severity,target,namespace,summary,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?,?)",
                        (cluster, mark, finding.id, str(finding.severity), finding.target, finding.namespace, finding.summary, ts, ts))
            for mark, old in still_open.items():
                # A check that could not run this time says nothing about its old findings.
                if mark not in seen and old["check_id"] not in report.skipped:
                    self.db.execute("UPDATE issues SET resolved=? WHERE id=?", (ts, old["id"]))
            return row.lastrowid

    def record_error(self, cluster: str, ts: float, error: str) -> None:
        """The cluster did not answer. Open issues stay open, because nothing is known about them."""
        with self.lock, self.db:
            self.db.execute("INSERT INTO scans(cluster,ts,ok,error) VALUES(?,?,0,?)", (cluster, ts, error[:500]))

    def prune(self, before: float) -> None:
        with self.lock, self.db:
            self.db.execute("DELETE FROM scans WHERE ts<?", (before,))
            self.db.execute("DELETE FROM issues WHERE resolved IS NOT NULL AND resolved<?", (before,))
            self.db.execute("DELETE FROM reports WHERE hash NOT IN (SELECT report FROM scans WHERE report IS NOT NULL)")

    def series(self, cluster: str, since: float, points: int = 240) -> list:
        """Scans for the charts. Long ranges are thinned out, but the worst scan of each interval stays."""
        with self.lock:
            rows = [dict(r) for r in self.db.execute(
                "SELECT id,ts,ok,error,score,critical,high,medium,low,info,objects FROM scans WHERE cluster=? AND ts>=? ORDER BY ts", (cluster, since))]
        for row in rows:
            row["objects"] = json.loads(row["objects"] or "{}")
        if len(rows) <= points:
            return rows
        size = len(rows) / points
        groups = [rows[int(i * size):int((i + 1) * size)] for i in range(points)]
        return [min(g, key=lambda r: (r["ok"], r["score"] if r["score"] is not None else -1)) for g in groups if g]

    def started(self, cluster: str):
        """Time of the oldest stored scan, or None."""
        with self.lock:
            return self.db.execute("SELECT MIN(ts) FROM scans WHERE cluster=?", (cluster,)).fetchone()[0]

    def issues(self, cluster: str, since: float, limit: int = 400) -> list:
        """Every issue that was open at some time since then, the newest first."""
        with self.lock:
            return [dict(r) for r in self.db.execute(
                "SELECT fingerprint,check_id,severity,target,namespace,summary,first_seen,last_seen,resolved FROM issues "
                "WHERE cluster=? AND (resolved IS NULL OR resolved>=?) ORDER BY first_seen DESC, id DESC LIMIT ?", (cluster, since, limit))]

    def first_seen(self, cluster: str) -> dict:
        with self.lock:
            return {r["fingerprint"]: r["first_seen"] for r in self.db.execute(
                "SELECT fingerprint, first_seen FROM issues WHERE cluster=? AND resolved IS NULL", (cluster,))}

    def report(self, cluster: str, scan_id: int):
        """The findings of one old scan."""
        with self.lock:
            row = self.db.execute("SELECT s.ts, s.score, r.data FROM scans s JOIN reports r ON r.hash=s.report WHERE s.cluster=? AND s.id=?",
                                  (cluster, scan_id)).fetchone()
        return {"ts": row["ts"], "score": row["score"], "findings": json.loads(zlib.decompress(row["data"]))} if row else None
