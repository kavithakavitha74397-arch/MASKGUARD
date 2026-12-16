"""Scan the organizer SQLite schema and write a safe Markdown report."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from security.scanner import create_read_only_engine, render_markdown_report, scan_database

DEFAULT_DATABASE = ROOT / "B1_Smart_Data_Masking_PII" / "B1_Smart_Data_Masking_PII" / "sql" / "sqlite" / "saffron_bank.db"
DEFAULT_REPORT = ROOT / "docs" / "detection_report.md"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=DEFAULT_DATABASE, help="SQLite database path (default: verified organizer database)")
    parser.add_argument("--output", type=Path, default=DEFAULT_REPORT, help="Markdown report output path")
    parser.add_argument("--sample-size", type=int, default=20, help="Maximum number of rows inspected per table")
    parser.add_argument("--test-summary", default="Not run; execute `pytest -q` separately.", help="Test result text to include in the report")
    args = parser.parse_args()

    database_path = args.database.resolve()
    if not database_path.is_file():
        parser.error(f"Database not found: {database_path}")
    if args.sample_size < 1:
        parser.error("--sample-size must be at least 1")

    engine = create_read_only_engine(str(database_path))
    try:
        scan = scan_database(engine, sample_size=args.sample_size, database_path=str(database_path))
    finally:
        engine.dispose()

    report = render_markdown_report(scan, test_summary=args.test_summary)
    output_path = args.output.resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report, encoding="utf-8")
    print(f"Inspected {len(scan.table_names)} tables and {len(scan.findings)} columns.")
    print(f"Report written to: {output_path}")
    print("Sample values were not written to the report or printed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
