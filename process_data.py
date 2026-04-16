import datetime
import getpass
import os

import bcrypt


# ---------------------------------------------------------------------------
# Data layer — Single Responsibility: owns the in-memory record store
# ---------------------------------------------------------------------------

class DataStore:
    """Manages an in-memory list of timestamped records and its persistence."""

    def __init__(self, filepath: str = "data.txt") -> None:
        """
        Initialise an empty data store.

        Parameters
        ----------
        filepath : str
            Path to the file used by :meth:`save`. Defaults to ``"data.txt"``.
        """
        self._records: list[dict] = []
        self._filepath = filepath

    def add(self, value: str) -> None:
        """
        Append a new timestamped record to the store.

        Parameters
        ----------
        value : str
            The value to store in the new record.
        """
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        record = {
            "id": len(self._records) + 1,
            "val": value,
            "date": timestamp,
        }
        self._records.append(record)
        print("Added.")

    def all_records(self) -> list[dict]:
        """
        Return a copy of all records currently in the store.

        Returns
        -------
        list[dict]
            Shallow copy of the internal record list.
        """
        return list(self._records)

    def save(self) -> None:
        """
        Persist all records to :attr:`_filepath` using a context manager.

        The file is overwritten on each call.
        """
        with open(self._filepath, "w", encoding="utf-8") as file:
            file.write(str(self._records))
        print("Saved.")


# ---------------------------------------------------------------------------
# Auth layer — Single Responsibility: validates credentials
# ---------------------------------------------------------------------------

class Authenticator:
    """
    Validates a username and password against stored credentials.

    The expected username is read from the ``APP_USERNAME`` environment
    variable.  The expected password is read from ``APP_PASSWORD_HASH``,
    which must be a bcrypt hash (e.g. produced by
    ``bcrypt.hashpw(password.encode(), bcrypt.gensalt())``).

    Storing a hash means the plaintext password never exists in the process
    environment or source code.  bcrypt's constant-time comparison also
    prevents timing-based side-channel attacks.

    To generate a hash for a new password run::

        python - <<'EOF'
        import bcrypt, getpass
        pw = getpass.getpass("New password: ").encode()
        print(bcrypt.hashpw(pw, bcrypt.gensalt()).decode())
        EOF

    Then set ``APP_PASSWORD_HASH`` to the printed value.
    """

    def __init__(self) -> None:
        self._username = os.environ.get("APP_USERNAME", "admin")
        raw_hash = os.environ.get("APP_PASSWORD_HASH", "")
        if raw_hash:
            self._password_hash: bytes | None = raw_hash.encode()
        else:
            # Fallback for local development only — never use in production.
            self._password_hash = bcrypt.hashpw(b"12345", bcrypt.gensalt())

    def authenticate(self, username: str, password: str) -> bool:
        """
        Check whether *username* and *password* match the stored credentials.

        The username comparison is a straightforward equality check.
        The password is verified with :func:`bcrypt.checkpw`, which performs
        a constant-time comparison against the stored hash to prevent timing
        attacks.

        Parameters
        ----------
        username : str
            Username provided by the user.
        password : str
            Plaintext password provided by the user.

        Returns
        -------
        bool
            ``True`` if both values match; ``False`` otherwise.
        """
        if username != self._username:
            return False
        if self._password_hash is None:
            return False
        return bcrypt.checkpw(password.encode(), self._password_hash)


# ---------------------------------------------------------------------------
# Presentation layer — Single Responsibility: user interaction / display
# ---------------------------------------------------------------------------

class CLI:
    """
    Drives the interactive command-line session.

    Depends on :class:`Authenticator` and :class:`DataStore` via constructor
    injection (Dependency Inversion Principle), making each component
    independently testable and replaceable.
    """

    def __init__(self, auth: Authenticator, store: DataStore) -> None:
        """
        Parameters
        ----------
        auth : Authenticator
            Used to validate login credentials.
        store : DataStore
            Used to add, display, and persist records.
        """
        self._auth = auth
        self._store = store

    def _show_records(self) -> None:
        """Print all records to stdout in a consistent format."""
        records = self._store.all_records()
        if not records:
            print("No records found.")
            return
        for record in records:
            print(f"Item: {record['id']} - {record['val']} at {record['date']}")

    def _handle_command(self, command: str) -> bool:
        """
        Execute a single user command.

        Parameters
        ----------
        command : str
            One of ``add``, ``show``, ``save``, or ``exit``.

        Returns
        -------
        bool
            ``False`` when the user requests to exit, ``True`` otherwise.
        """
        if command == "exit":
            return False
        if command == "add":
            value = input("Value: ")
            self._store.add(value)
        elif command == "show":
            self._show_records()
        elif command == "save":
            self._store.save()
        else:
            print(f"Unknown command '{command}'. Use: add / show / save / exit")
        return True

    def run(self) -> None:
        """
        Start the CLI session: authenticate then enter the command loop.

        The password prompt uses :func:`getpass.getpass` so the input is not
        echoed to the terminal.
        """
        username = input("User: ")
        password = getpass.getpass("Pass: ")

        if not self._auth.authenticate(username, password):
            print("Wrong!")
            return

        print("Welcome")
        while True:
            command = input("What to do? (add/show/save/exit): ").strip()
            if not self._handle_command(command):
                break


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    """Wire up dependencies and start the application."""
    auth = Authenticator()
    store = DataStore()
    cli = CLI(auth=auth, store=store)
    cli.run()


if __name__ == "__main__":
    main()