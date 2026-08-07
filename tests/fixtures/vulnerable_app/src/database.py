import sqlite3


def find_user(name: str):
    connection = sqlite3.connect(":memory:")
    return connection.execute(f"SELECT * FROM users WHERE name = '{name}'")
