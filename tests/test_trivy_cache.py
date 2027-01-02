import importlib.util
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location('freshness', Path(__file__).parents[1] / 'setup-trivy/freshness.py')
freshness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(freshness)
NOW = datetime(2026, 12, 30, tzinfo=timezone.utc)


@pytest.fixture
def cache(tmp_path):
    for key in ('db/metadata.json', 'vex/repositories/default/cache.json', 'vex/repositories/dhi-vex/cache.json'):
        path = tmp_path / key
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({'UpdatedAt': NOW.isoformat()}))
        if key.startswith('vex/'):
            (path.parent / '0.1/pkg').mkdir(parents=True)
            (path.parent / '0.1/pkg/data.json').write_text('{}')
    return tmp_path


def test_fresh(cache):
    freshness.check(cache, NOW)


@pytest.mark.parametrize('key,minutes', [('db/metadata.json', 2161), ('vex/repositories/default/cache.json', 61),
                                         ('vex/repositories/dhi-vex/cache.json', 61), ('db/metadata.json', -6)])
def test_bad_age(cache, key, minutes):
    (cache / key).write_text(json.dumps({'UpdatedAt': (NOW - timedelta(minutes=minutes)).isoformat(),
                                        'DownloadedAt': NOW.isoformat()}))
    with pytest.raises(ValueError):
        freshness.check(cache, NOW)


@pytest.mark.parametrize('path', ['default/0.1/pkg/data.json', 'dhi-vex/cache.json'])
def test_incomplete(cache, path):
    (cache / 'vex/repositories' / path).unlink()
    with pytest.raises((ValueError, FileNotFoundError)):
        freshness.check(cache, NOW)


@pytest.mark.parametrize('key,updated,now,accepted', [
    ('db/metadata.json', freshness.OUTAGE_DB, freshness.OUTAGE_END - timedelta(seconds=1), True),
    ('db/metadata.json', freshness.OUTAGE_DB, freshness.OUTAGE_END, False),
    ('db/metadata.json', '2026-12-31T07:08:15Z', freshness.OUTAGE_END - timedelta(seconds=1), False),
    ('vex/repositories/default/cache.json', freshness.OUTAGE_DB, freshness.OUTAGE_END - timedelta(seconds=1), False),
])
def test_outage_exception(cache, capsys, key, updated, now, accepted):
    for path in (cache / 'db/metadata.json', *cache.glob('vex/repositories/*/cache.json')):
        path.write_text(json.dumps({'UpdatedAt': now.isoformat()}))
    (cache / key).write_text(json.dumps({'UpdatedAt': updated}))
    if accepted:
        freshness.check(cache, now)
        assert '::warning' in capsys.readouterr().out
    else:
        with pytest.raises(ValueError):
            freshness.check(cache, now)
