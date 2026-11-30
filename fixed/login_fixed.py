import os
import re
import sqlite3

# Credential comes from the environment; missing credentials fail closed.
DB_PASSWORD = os.environ.get("DB_PASSWORD")

# Only 3–32 ASCII letters, digits, or underscores are accepted.
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,32}$")


def get_user(conn: sqlite3.Connection, username: str, actor: str = ""):
    # Validate both names to reject malformed input before database access.
    if not USERNAME_PATTERN.fullmatch(username):
        raise ValueError("Invalid username")
    if actor and not USERNAME_PATTERN.fullmatch(actor):
        raise ValueError("Invalid username")

    # Actors may only read their own record.
    if actor and actor != username:
        raise PermissionError("Not allowed to read this user")

    # A parameter binds the username as data, preventing SQL injection.
    query = "SELECT * FROM users WHERE username = ?"
    return conn.execute(query, (username,)).fetchall()


def check_password(password: str) -> bool:
    # Exact-match check is disabled unless a database password is configured.
    return bool(DB_PASSWORD) and password == DB_PASSWORD
