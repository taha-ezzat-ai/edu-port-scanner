
"""Allow `python -m edu_port_scanner` to start the command-line tool."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
