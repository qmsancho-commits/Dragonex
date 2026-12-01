import sqlite3
from pathlib import Path
from datetime import datetime, timezone

class Database:
    def __init__(self, path=None):
        base = Path.home() / "AppData" / "Local" / "Dragonex"
        base.mkdir(parents=True, exist_ok=True)
        self.path = Path(path) if path else base / "dragonex.sqlite3"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript("""
        CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY, url TEXT NOT NULL,
          title TEXT, visited_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS bookmarks(id INTEGER PRIMARY KEY, url TEXT UNIQUE NOT NULL,
          title TEXT, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS security_logs(id INTEGER PRIMARY KEY, category TEXT,
          severity TEXT, message TEXT, created_at TEXT NOT NULL);
        """)
        self.conn.commit()

    def add_history(self, url, title):
        self.conn.execute("INSERT INTO history(url,title,visited_at) VALUES(?,?,?)",
                          (url, title, datetime.now(timezone.utc).isoformat()))
        self.conn.commit()

    def history(self, query=""):
        return self.conn.execute("""SELECT url,title,visited_at FROM history
            WHERE url LIKE ? OR title LIKE ? ORDER BY id DESC LIMIT 1000""",
            (f"%{query}%", f"%{query}%")).fetchall()

    def clear_history(self):
        self.conn.execute("DELETE FROM history")
        self.conn.commit()

    def add_bookmark(self, url, title):
        self.conn.execute("INSERT OR IGNORE INTO bookmarks(url,title,created_at) VALUES(?,?,?)",
                          (url, title, datetime.now(timezone.utc).isoformat()))
        self.conn.commit()

    def bookmarks(self):
        return self.conn.execute("SELECT url,title FROM bookmarks ORDER BY title").fetchall()

    def log(self, category, severity, message):
        self.conn.execute("INSERT INTO security_logs(category,severity,message,created_at) VALUES(?,?,?,?)",
                          (category, severity, message, datetime.now(timezone.utc).isoformat()))
        self.conn.commit()

    def logs(self):
        return self.conn.execute("SELECT category,severity,message,created_at FROM security_logs ORDER BY id DESC LIMIT 500").fetchall()
