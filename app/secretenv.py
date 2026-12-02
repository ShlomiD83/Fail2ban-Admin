"""Secrets from the environment or from a file (Docker / Compose secrets).

Every secret setting X can also be given as X_FILE, the path of a file holding the value, typically
/run/secrets/<name>. That keeps the value out of `docker inspect`, Portainer's stack view and the process
environment. The file's content is used with surrounding whitespace (the final newline) stripped.
"""
import os
import sys


# gunicorn stops for good when a worker exits with this code ("Worker failed to boot"); with any other code it
# starts the worker again, twice a second, forever, and the container never shows the error as a stop.
BOOT_ERROR = 3


def stop(message):
    """A configuration error at start-up: print it and stop the container."""
    print(message, file=sys.stderr, flush=True)
    raise SystemExit(BOOT_ERROR)


def secret_env(name, default=""):
    """The value of `name`, read from the file named by `name`_FILE when that is set.

    Stops the app with a clear message when the file can't be read or is empty: an empty secret would
    otherwise fall back silently (a random SECRET_KEY signs everyone out on each restart)."""
    path = os.environ.get(name + "_FILE", "").strip()
    value = os.environ.get(name)
    if not path:
        return value if value is not None else default
    if value:
        print(f"warning: both {name} and {name}_FILE are set; using the file", file=sys.stderr)
    try:
        with open(path, encoding="utf-8") as fh:
            content = fh.read().strip()
    except OSError as e:
        stop(f"Cannot read {name}_FILE {path!r}: {e.strerror or e}. The panel's user must be able "
             "to read it (check the file's owner and mode).")
    if not content:
        stop(f"{name}_FILE {path!r} is empty.")
    return content
