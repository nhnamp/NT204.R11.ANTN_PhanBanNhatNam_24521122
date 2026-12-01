"""Entry point. Parse arguments, then hand control to ids.cli."""

import sys

from ids.alert_cli import alert_main, report_main
from ids.cli import parse_args, run


def main(argv: list[str] | None = None) -> int:
    """Run one capture session and return its exit code."""
    args = sys.argv[1:] if argv is None else argv
    if args[:1] == ["alert"]:
        return alert_main(args[1:])
    if args[:1] == ["report"]:
        return report_main(args[1:])
    return run(parse_args(args))


if __name__ == "__main__":
    sys.exit(main())
