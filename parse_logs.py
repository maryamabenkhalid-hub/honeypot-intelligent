"""
parse_logs.py
-------------
Lit cowrie.json (ou cowrie.json.YYYY-MM-DD) et insère les événements
dans la base SQLite honeypot.db.

Usage :
    python parse_logs.py                        # lit cowrie.json par défaut
    python parse_logs.py --log /path/to/file    # chemin personnalisé
    python parse_logs.py --reset                # recrée la BDD depuis zéro
"""

import json
import sqlite3
import argparse
from pathlib import Path
from datetime import datetime

# ── Config ────────────────────────────────────────────────────────────────────

LOG_FILE = "cowrie.json"
DB_FILE  = "honeypot.db"
SCHEMA   = "schema.sql"

# Commandes considérées comme dangereuses
DANGEROUS_COMMANDS = {
    "wget", "curl", "chmod", "python", "python3", "perl", "bash", "sh",
    "nc", "ncat", "nmap", "rm", "dd", "mkfs", "passwd", "sudo", "su",
    "crontab", "at", "tftp", "ftp", "scp", "base64", "iptables",
}

# ── DB ────────────────────────────────────────────────────────────────────────

def get_db(reset: bool = False) -> sqlite3.Connection:
    db_path = Path(DB_FILE)
    if reset and db_path.exists():
        db_path.unlink()
        print("[reset] Base de données supprimée.")

    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row

    schema_path = Path(SCHEMA)
    if schema_path.exists():
        conn.executescript(schema_path.read_text())
    else:
        # Schéma embarqué si schema.sql absent
        conn.executescript(EMBEDDED_SCHEMA)

    conn.commit()
    return conn


# ── Parsing ───────────────────────────────────────────────────────────────────

def is_dangerous(command: str) -> bool:
    """Vérifie si la première partie de la commande est sensible."""
    first_word = command.strip().split()[0] if command.strip() else ""
    return first_word in DANGEROUS_COMMANDS


def parse_log_file(log_path: str, conn: sqlite3.Connection) -> dict:
    """Parse le fichier JSON ligne par ligne et insère en base."""
    stats = {"sessions": 0, "logins": 0, "commands": 0, "files": 0, "skipped": 0}
    sessions_seen = set()

    with open(log_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                stats["skipped"] += 1
                continue

            event_id  = event.get("eventid", "")
            session   = event.get("session", "unknown")
            timestamp = event.get("timestamp", "")
            src_ip    = event.get("src_ip", "")
            src_port  = event.get("src_port")

            # ── Nouvelle session ──────────────────────────────────────────────
            if session not in sessions_seen:
                sessions_seen.add(session)
                conn.execute("""
                    INSERT OR IGNORE INTO sessions (id, ip, port, start_time)
                    VALUES (?, ?, ?, ?)
                """, (session, src_ip, src_port, timestamp))
                stats["sessions"] += 1

            # ── Login attempt ─────────────────────────────────────────────────
            if event_id in ("cowrie.login.failed", "cowrie.login.success"):
                success = 1 if event_id == "cowrie.login.success" else 0
                conn.execute("""
                    INSERT INTO login_attempts (session_id, username, password, success, timestamp)
                    VALUES (?, ?, ?, ?, ?)
                """, (session, event.get("username"), event.get("password"), success, timestamp))

                if success:
                    conn.execute("UPDATE sessions SET success=1 WHERE id=?", (session,))
                stats["logins"] += 1

            # ── Commande exécutée ─────────────────────────────────────────────
            elif event_id == "cowrie.command.input":
                cmd = event.get("input", "")
                dangerous = 1 if is_dangerous(cmd) else 0
                conn.execute("""
                    INSERT INTO commands (session_id, command, timestamp, dangerous)
                    VALUES (?, ?, ?, ?)
                """, (session, cmd, timestamp, dangerous))
                stats["commands"] += 1

            # ── Transfert de fichier ──────────────────────────────────────────
            elif event_id in ("cowrie.session.file_download", "cowrie.session.file_upload"):
                direction = "download" if "download" in event_id else "upload"
                conn.execute("""
                    INSERT INTO file_transfers (session_id, filename, url, shasum, direction, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (session, event.get("filename"), event.get("url"),
                      event.get("shasum"), direction, timestamp))
                stats["files"] += 1

            # ── Fin de session ────────────────────────────────────────────────
            elif event_id == "cowrie.session.closed":
                duration = event.get("duration", 0)
                conn.execute("""
                    UPDATE sessions SET end_time=?, duration_sec=? WHERE id=?
                """, (timestamp, duration, session))

    conn.commit()
    return stats


# ── Scoring ───────────────────────────────────────────────────────────────────

BADGE_RULES = [
    (80, "🔴 APT Détecté"),
    (50, "🟠 Attaquant Avancé"),
    (20, "🟡 Script Kiddie Capturé"),
    (0,  "⚪ Scanner Basique"),
]

def compute_scores(conn: sqlite3.Connection):
    """Calcule un score de dangerosité pour chaque session et attribue un badge."""
    sessions = conn.execute("SELECT id, success FROM sessions").fetchall()

    for s in sessions:
        sid = s["id"]

        nb_logins    = conn.execute(
            "SELECT COUNT(*) FROM login_attempts WHERE session_id=?", (sid,)).fetchone()[0]
        nb_commands  = conn.execute(
            "SELECT COUNT(*) FROM commands WHERE session_id=?", (sid,)).fetchone()[0]
        nb_dangerous = conn.execute(
            "SELECT COUNT(*) FROM commands WHERE session_id=? AND dangerous=1", (sid,)).fetchone()[0]
        nb_files     = conn.execute(
            "SELECT COUNT(*) FROM file_transfers WHERE session_id=?", (sid,)).fetchone()[0]

        score = 0
        score += min(nb_logins, 20)        # jusqu'à +20 pts (brute force)
        score += nb_commands * 2           # +2 pts par commande
        score += nb_dangerous * 10         # +10 pts par commande dangereuse
        score += nb_files * 15             # +15 pts par fichier téléchargé
        score += 10 if s["success"] else 0 # +10 si login accepté

        badge = next(b for (threshold, b) in BADGE_RULES if score >= threshold)

        conn.execute(
            "UPDATE sessions SET score=?, badge=? WHERE id=?",
            (score, badge, sid)
        )

    conn.commit()
    print(f"[scoring] {len(sessions)} sessions scorées.")


# ── Stats ─────────────────────────────────────────────────────────────────────

def print_stats(conn: sqlite3.Connection):
    print("\n── Résumé ───────────────────────────────────────────")

    total = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
    print(f"  Sessions totales   : {total}")

    top_ips = conn.execute("""
        SELECT ip, COUNT(*) as nb FROM sessions GROUP BY ip ORDER BY nb DESC LIMIT 5
    """).fetchall()
    print("\n  Top 5 IP attaquantes :")
    for row in top_ips:
        print(f"    {row['ip']:<20} {row['nb']} sessions")

    top_users = conn.execute("""
        SELECT username, COUNT(*) as nb FROM login_attempts
        GROUP BY username ORDER BY nb DESC LIMIT 5
    """).fetchall()
    print("\n  Top 5 usernames :")
    for row in top_users:
        print(f"    {row['username']:<20} {row['nb']} tentatives")

    top_cmds = conn.execute("""
        SELECT command, COUNT(*) as nb FROM commands
        GROUP BY command ORDER BY nb DESC LIMIT 5
    """).fetchall()
    print("\n  Top 5 commandes :")
    for row in top_cmds:
        print(f"    {row['command'][:40]:<42} {row['nb']}x")

    badges = conn.execute("""
        SELECT badge, COUNT(*) as nb FROM sessions
        GROUP BY badge ORDER BY nb DESC
    """).fetchall()
    print("\n  Distribution des badges :")
    for row in badges:
        print(f"    {row['badge']:<30} {row['nb']}")

    print("─────────────────────────────────────────────────────\n")


# ── Main ──────────────────────────────────────────────────────────────────────

EMBEDDED_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY, ip TEXT NOT NULL, port INTEGER, protocol TEXT,
    start_time TEXT, end_time TEXT, duration_sec REAL DEFAULT 0,
    success INTEGER DEFAULT 0, score INTEGER DEFAULT 0, badge TEXT
);
CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, username TEXT,
    password TEXT, success INTEGER DEFAULT 0, timestamp TEXT
);
CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, command TEXT,
    timestamp TEXT, dangerous INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS file_transfers (
    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, filename TEXT,
    url TEXT, shasum TEXT, direction TEXT, timestamp TEXT
);
"""

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Parse les logs Cowrie → SQLite")
    parser.add_argument("--log",   default=LOG_FILE, help="Chemin vers cowrie.json")
    parser.add_argument("--db",    default=DB_FILE,  help="Chemin vers la base SQLite")
    parser.add_argument("--reset", action="store_true", help="Recrée la BDD depuis zéro")
    args = parser.parse_args()

    DB_FILE = args.db
    conn = get_db(reset=args.reset)

    print(f"[parse] Lecture de {args.log} ...")
    stats = parse_log_file(args.log, conn)
    print(f"[parse] Inséré → sessions:{stats['sessions']}  logins:{stats['logins']}  "
          f"commandes:{stats['commands']}  fichiers:{stats['files']}  "
          f"lignes ignorées:{stats['skipped']}")

    print("[scoring] Calcul des scores et badges ...")
    compute_scores(conn)

    print_stats(conn)
    conn.close()
