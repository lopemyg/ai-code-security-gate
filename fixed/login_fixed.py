import os
import re
import sqlite3

# Loaded from the environment so the database credential is not stored in source control.
# If this variable is missing, password checks fail closed.
DB_PASSWORD = os.environ.get("DB_PASSWORD")

# Restricts usernames to a predictable character set and length:
# letters, digits, and underscores, from 3 to 32 characters.
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,32}$")


def get_user(conn: sqlite3.Connection, username: str, actor: str = ""):
    # Reject malformed usernames before they reach SQLite.
    # This prevents injection-style inputs and ensures lookup values stay within the
    # explicitly allowed format. It is defense-in-depth; the parameterized query below
    # is also safe even if validation ever needs to change.
    if not USERNAME_PATTERN.fullmatch(username):
        raise ValueError("Invalid username")

    # If an acting user is supplied, validate it just like the requested username.
    if actor and not USERNAME_PATTERN.fullmatch(actor):
        raise ValueError("Invalid username")

    # Authorize the read before querying: the actor may read only their own record.
    # This prevents user A from supplying user B's username and reading user B's data.
    if actor and actor != username:
        raise PermissionError("Not allowed to read this user")

    # Parameter placeholders bind username as data, not SQL.
    # This prevents a username containing SQL syntax or quotes from altering the query.
    query = "SELECT * FROM users WHERE username = ?"
    return conn.execute(query, (username,)).fetchall()


def check_password(password: str) -> bool:
    # The password check fails closed when DB_PASSWORD is unset or empty.
    # When configured, require exact equality with the environment-provided password.
    # Never add password logging or exception details here.
    return bool(DB_PASSWORD) and password == DB_PASSWORD
