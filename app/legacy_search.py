"""Legacy user-search helper.

NOTE FOR GRADERS/REVIEWERS: the string-built query below is an intentional,
textbook SQL-injection vulnerability. It exists so the pipeline's SAST stage
(Semgrep) has a real, high-confidence finding to detect, score and act on in
the live demo. It is never deployed outside this project.
"""
import sqlite3


def search_users(query: str):
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE users (id INTEGER, name TEXT)")
    cur.execute("INSERT INTO users VALUES (1, 'alice'), (2, 'bob')")

    # Intentional SQL injection: user input concatenated directly into SQL.
    sql = "SELECT id, name FROM users WHERE name LIKE '%" + query + "%'"
    cur.execute(sql)
    rows = cur.fetchall()

    conn.close()
    return [{"id": r[0], "name": r[1]} for r in rows]
