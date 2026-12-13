"""Offline-only CLI for the H-12 SEO packet and the YFC growth review."""
from __future__ import annotations

import argparse
import json
import sys

from marketing.seo_research import SeoResearchDenied, build_packet
from marketing.yfc_growth_review import build_growth_review

MAX_STDIN_BYTES = 256 * 1024


def _unique_input(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise SeoResearchDenied("duplicate_input_key")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build one offline SEO evidence packet")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--growth-review", action="store_true", help="Build a draft-only YFC growth review")
    args = parser.parse_args(argv)
    if args.growth_review and args.format != "json":
        parser.error("--growth-review emits structured JSON")
    try:
        raw = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
        if len(raw) > MAX_STDIN_BYTES:
            raise SeoResearchDenied("input_too_large")
        if args.growth_review:
            packet = build_growth_review(json.loads(raw, object_pairs_hook=_unique_input))
        else:
            packet = build_packet(json.loads(raw))
    except SeoResearchDenied as exc:
        print(json.dumps({"status": "REJECTED", "reason": str(exc)}))
        return 2
    except (ValueError, TypeError, RecursionError, OverflowError):
        print(json.dumps({"status": "REJECTED", "reason": "input_invalid"}))
        return 2
    if args.format == "markdown":
        print(packet["markdown"], end="")
    else:
        print(json.dumps(packet, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
