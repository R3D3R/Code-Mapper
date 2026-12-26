import sqlite3


def run_query(sql):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute(sql)
    return cur.fetchall()
