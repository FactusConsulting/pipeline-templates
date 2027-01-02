"""Fail closed if a proxy or runner cache returns expired scanner data."""
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Aqua Security disabled DB publishing on 2026-12-31 (aquasecurity/trivy-db#731).
# Accept only that last database, and only until the end date. Delete afterwards.
OUTAGE_DB = '2026-12-31T07:08:14.143578721Z'
OUTAGE_END = datetime(2027, 1, 7, tzinfo=timezone.utc)


def check(root, now):
    def fresh(file, hours):
        data = json.loads(file.read_text())
        if hours == 36 and data['UpdatedAt'] == OUTAGE_DB and now < OUTAGE_END:
            print(f'::warning title=Old Trivy database::Accepting the database from {OUTAGE_DB} until '
                  f'{OUTAGE_END:%Y-%m-%d} UTC. Newer vulnerabilities are missing. See aquasecurity/trivy-db#731.')
            return
        updated = datetime.fromisoformat(data['UpdatedAt'].replace('Z', '+00:00'))
        if not -timedelta(minutes=5) <= now - updated <= timedelta(hours=hours):
            raise ValueError(f'{file}: invalid or stale update timestamp {updated}')

    # Use the publisher timestamp, not the time Nexus served us the archive.
    fresh(root / 'db/metadata.json', 36)
    for name in ('default', 'dhi-vex'):
        folder = root / 'vex/repositories' / name
        fresh(folder / 'cache.json', 1)
        if not any((folder / '0.1/pkg').rglob('*.json')):
            raise ValueError(f'{name}: missing VEX data')


if __name__ == '__main__':
    check(Path(sys.argv[1]), datetime.now(timezone.utc))
