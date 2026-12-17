import sqlite3, json
from pathlib import Path
DB=Path(__file__).resolve().parent/'local_history.sqlite3'
def connect():
    c=sqlite3.connect(DB)
    c.execute('CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, result TEXT NOT NULL)')
    return c
def load():
    with connect() as c: return [json.loads(row[0]) for row in c.execute('SELECT result FROM scans ORDER BY id')]
def save(r):
    with connect() as c: c.execute('INSERT INTO scans(result) VALUES (?)',(json.dumps(r),))
def clear():
    with connect() as c: c.execute('DELETE FROM scans')
