import sqlite3


class Store:
    def __init__(self, path):
        self.conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)

    def recent(self, status, days):
        return self.conn.execute(
            "SELECT id, status, total FROM orders WHERE status = ? AND created > date('now', ?)", (status, f"-{days} days")
        ).fetchall()
