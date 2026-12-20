"""Owner-only, explicit disposition of exhausted unconfirmed alert receipts."""
from __future__ import annotations

import argparse
import json
import os
from datetime import UTC, datetime

from .core import InputError
from .delivery_contract import review_exhausted, stats
from .telegram_sender import TARGET


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event-id", type=int, action="append", required=True)
    parser.add_argument("--confirm-no-resend", action="store_true", required=True)
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print(json.dumps({"status": "REJECTED"}))
        return 2
    os.umask(0o077)
    try:
        added = review_exhausted(TARGET, tuple(args.event_id), now=datetime.now(UTC))
        queue = stats(TARGET, include_review=True)
    except (InputError, OSError):
        print(json.dumps({"status": "REJECTED"}))
        return 2
    print(json.dumps({"status": "REVIEWED_UNCONFIRMED_NO_RESEND",
                      "new_reviews": added, "queue": queue}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
