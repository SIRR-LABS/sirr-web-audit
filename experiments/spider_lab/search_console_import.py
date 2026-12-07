"""Offline import of English Search Console Performance Queries CSV exports."""
import csv
import hashlib
import io
import re
from datetime import date
from decimal import Decimal, localcontext
from pathlib import Path
import stat

MAX_BYTES = 8 * 1024 * 1024
MAX_ROWS = 1000
HEADER = ['Top queries', 'Clicks', 'Impressions', 'CTR', 'Position']


def require(ok, message):
    if not ok:
        raise ValueError(message)


def period(start, end):
    for value in (start, end):
        require(isinstance(value, str) and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', value), 'Invalid date')
    a, b = date.fromisoformat(start), date.fromisoformat(end)
    require(a <= b, 'Reversed period')
    return (b-a).days+1


def number(value, pattern):
    require(len(value) <= 24 and re.fullmatch(pattern, value), 'Invalid numeric field')
    return Decimal(value)


def read_csv(path):
    """Read a bounded regular file from a trusted local workspace."""
    path = Path(path)
    require(stat.S_ISREG(path.stat().st_mode), 'CSV input must be a regular file')
    with path.open('rb') as stream:
        raw = stream.read(MAX_BYTES + 1)
    require(0 < len(raw) <= MAX_BYTES, 'CSV byte limit')
    return raw


def parse(raw, *, property_id, start, end, search_type, filter_profile):
    """Metadata is caller-declared, not authenticated by the CSV."""
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_BYTES, 'CSV byte limit')
    days = period(start, end)
    for value in (property_id, filter_profile):
        require(isinstance(value, str) and 0 < len(value) <= 512 and value == value.strip()
                and not any(ord(c) < 32 or ord(c) == 127 for c in value), 'Invalid metadata')
    require(search_type in ('web', 'image', 'video', 'news'), 'Unsupported search type')
    reader = csv.reader(io.StringIO(raw.decode('utf-8-sig'), newline=''), strict=True)
    rows = {}
    try:
        require(next(reader, None) == HEADER, 'Unsupported CSV header; expected English Queries export')
        for row in reader:
            require(len(rows) < MAX_ROWS and len(row) == 5, 'Row limit or invalid column count')
            query, clicks, impressions, ctr, position = row
            require(0 < len(query) <= 2048 and not any(ord(c) < 32 or ord(c) == 127 for c in query)
                    and query not in rows, 'Invalid or duplicate query')
            c = int(number(clicks, r'[0-9]{1,15}'))
            i = int(number(impressions, r'[0-9]{1,15}'))
            require(0 <= c <= i and i > 0, 'Invalid clicks/impressions')
            require(ctr.endswith('%'), 'CTR must be percent')
            t = number(ctr[:-1], r'[0-9]{1,3}(?:\.[0-9]{1,6})?')
            p = number(position, r'[0-9]{1,9}(?:\.[0-9]{1,6})?')
            require(0 <= t <= 100 and p >= 1, 'Invalid CTR/position')
            # Allow half of the displayed rounding unit, without division rounding.
            with localcontext() as ctx:
                ctx.prec = 40
                tolerance = Decimal(5).scaleb(t.as_tuple().exponent-1)
                require(abs(t*i-100*c) <= tolerance*i, 'CTR inconsistent with counts')
            rows[query] = {'clicks': c, 'impressions': i, 'ctr_percent': str(t), 'average_position': str(p)}
    except csv.Error as exc:
        raise ValueError('Malformed CSV') from exc
    return {'schema': 'sirr-gsc-queries/1', 'property_id': property_id, 'start': start, 'end': end,
            'days': days, 'search_type': search_type, 'filter_profile': filter_profile,
            'source_sha256': hashlib.sha256(raw).hexdigest(), 'provenance': 'caller_supplied_unverified',
            'coverage': 'unknown', 'row_count': len(rows), 'rows': rows,
            'limitations': ['Query exports may omit anonymized or truncated rows.',
                            'Missing query is not zero traffic. Metadata is caller-declared.',
                            'Average position is not a live rank. Row sums are not property totals.']}


def compare(before_raw, after_raw, *, property_id, search_type, filter_profile, before_start, before_end, after_start, after_end):
    """Compare equal-duration, non-overlapping exports with shared declared scope."""
    scope = dict(property_id=property_id, search_type=search_type, filter_profile=filter_profile)
    a = parse(before_raw, start=before_start, end=before_end, **scope)
    b = parse(after_raw, start=after_start, end=after_end, **scope)
    require(a['days'] == b['days'] and a['end'] < b['start'], 'Periods must be equal-length and ordered, non-overlapping')
    rows = []
    for query in sorted(a['rows'].keys() | b['rows'].keys()):
        left, right = a['rows'].get(query), b['rows'].get(query)
        row = {'query': query, 'state': 'matched' if left is not None and right is not None else 'unknown',
               'before': left, 'after': right, 'click_delta': None, 'impression_delta': None, 'position_delta': None}
        if row['state'] == 'matched':
            with localcontext() as ctx:
                ctx.prec = 40
                row.update(click_delta=right['clicks']-left['clicks'], impression_delta=right['impressions']-left['impressions'],
                           position_delta=str(Decimal(right['average_position'])-Decimal(left['average_position'])))
        rows.append(row)
    return {'schema': 'sirr-gsc-comparison/1', 'before_sha256': a['source_sha256'], 'after_sha256': b['source_sha256'],
            'scope': scope, 'before_period': [before_start, before_end], 'after_period': [after_start, after_end],
            'coverage': 'unknown', 'provenance': 'caller_supplied_unverified',
            'counts': {'before_rows': a['row_count'], 'after_rows': b['row_count'],
                       'matched': sum(r['state'] == 'matched' for r in rows),
                       'unknown': sum(r['state'] == 'unknown' for r in rows)},
            'limitations': a['limitations'] + ['Deltas are after minus before; negative position delta indicates lower reported average position.'],
            'rows': rows}
