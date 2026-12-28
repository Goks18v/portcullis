import sqlite3


class Store:
    def __init__(self, path):
        self.conn = sqlite3.connect(path)

    def query(self, sql):
        return self.conn.execute(sql).fetchall()
