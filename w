import hashlib
import logging
import os
import random
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from itertools import zip_longest

import pandas as pd
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from API_cnx.elasticsearch_api import ElasticsearchAPI
from hosting.management.commands.waf_logs_preprocess import (
    AVI_EXTRACTED_FIELDS,
    F5_EXTRACTED_FIELDS,
    INDEX_NAME,
    VALID_HTTP_METHODS,
    _normalize_url_path,
    _parse_valid_ip,
    _sanitize_text,
    add_ml_features,
    clean_waf_logs_df,
    normalize_hit,
)
from hosting.models import AviIwaf, F5Asm
from utils.elasticsearch_filters import get_waf_ml_logs_query

logger = logging.getLogger('rss')

ACTIONS = {'avi': ('rejected', 'flagged'), 'f5': ('blocked', 'alerted')}
REGION_TIMEZONES = {'emea': 'Europe/Paris', 'apac': 'Asia/Singapore', 'amer': 'America/New_York'}
LABEL_COLUMNS = ('llm_label', 'llm_confidence', 'llm_reason')
MAX_RETRIES = 3
MAX_SIGNATURES_PER_GROUP = 20
MAX_EVENTS_PER_SIGNATURE = 3
MAX_COVERAGE_EVENTS = 200
MAX_PAYLOAD_LENGTH = 2000
EVAL_SHARE = 5  # 1 out of 5 signatures is reserved for evaluation

LETTERS_RE = re.compile(r'[^\W\d_]+')
DIGITS_RE = re.compile(r'\d+')


def _text(value):
    return '' if value is None or pd.isna(value) else str(value)


def _event_signature(row, seed):
    """Hash VS, rule, normalized path, matched element and payload shape."""
    payload_shape = DIGITS_RE.sub('0', LETTERS_RE.sub('a', _text(row['waf_match_value'])))[:100]
    parts = (
        str(seed),
        _text(row['vs_name']) or _text(row['vs_ip']),
        _text(row['waf_rule_id']),
        _normalize_url_path(_text(row['url_path'])),
        _text(row['waf_match_element']),
        payload_shape,
    )
    return hashlib.sha256('\x00'.join(parts).encode('utf-8', 'replace')).hexdigest()


def _interleave(lists):
    """Take one item from each list in turns."""
    return [item for turn in zip_longest(*lists) for item in turn if item is not None]


class EventSampler:
    """Keep a bounded and diverse training sample plus a random evaluation sample."""

    def __init__(self, eval_size, seed):
        self.eval_size = eval_size
        self.seed = seed
        self.rng = random.Random(seed)
        self.groups = defaultdict(dict)
        self.eval_rows = []
        self.eval_seen = 0
        self.events_per_signature = Counter()

    def add(self, row, use_for_eval=True):
        signature = _event_signature(row, self.seed)
        row['signature_id'] = signature[:16]

        # Each signature belongs to a single dataset, so evaluation never repeats training patterns
        if int(signature[-8:], 16) % EVAL_SHARE == 0:
            if use_for_eval:
                self._add_eval(row)
            return

        vs_key = _text(row['vs_name']) or _text(row['vs_ip'])
        group = self.groups[(row['event_action'], vs_key, row['local_hour'])]
        if signature in group:
            return
        # Keeping the lowest hashes is a random choice of signatures, regardless of their volume
        if len(group) >= MAX_SIGNATURES_PER_GROUP:
            highest = max(group)
            if signature > highest:
                return
            del group[highest]
        group[signature] = row

    def _add_eval(self, row):
        self.eval_seen += 1
        if len(self.eval_rows) < self.eval_size:
            self.eval_rows.append(row)
            return
        idx = self.rng.randrange(self.eval_seen)
        if idx < self.eval_size:
            self.eval_rows[idx] = row

    def select_training(self, action, quota):
        """Spread the quota across virtual services and, inside each one, across hours."""
        hours_by_vs = defaultdict(list)
        for (group_action, vs_key, _), group in sorted(self.groups.items(), key=lambda item: item[0]):
            if group_action == action:
                hours_by_vs[vs_key].append([group[signature] for signature in sorted(group)])

        vs_lists = []
        for hour_lists in hours_by_vs.values():
            self.rng.shuffle(hour_lists)
            vs_lists.append(_interleave(hour_lists))
        self.rng.shuffle(vs_lists)

        selected = []
        for row in _interleave(vs_lists):
            if len(selected) >= quota:
                break
            if self.events_per_signature[row['signature_id']] < MAX_EVENTS_PER_SIGNATURE:
                self.events_per_signature[row['signature_id']] += 1
                selected.append(row)
        return selected


# waf_events_sample
class Command(BaseCommand):
    help = 'Build a diverse sample of WAF events (all virtual services and hours) for LLM labeling'

    def add_arguments(self, parser):
        parser.add_argument('--region', type=str, default='emea', choices=['emea', 'apac', 'amer'])
        parser.add_argument('--technology', type=str, default='avi', choices=['avi', 'f5'])
        parser.add_argument('--days', type=int, default=120, help='Lookback window in days')
        parser.add_argument('--start_date', type=str, default=None, help='Optional start date (YYYY-MM-DD)')
        parser.add_argument('--end_date', type=str, default=None, help='Optional end date (YYYY-MM-DD)')
        parser.add_argument('--step_hours', type=int, default=25, help='Hours between 1-hour windows')
        parser.add_argument('--sample_events', type=int, default=10000, help='Training events to select')
        parser.add_argument('--eval_events', type=int, default=1000, help='Random evaluation events')
        parser.add_argument('--max_hits_per_window', type=int, default=None, help='Only for quick tests')
        parser.add_argument('--skip_coverage', action='store_true', help='Do not search for missing VS')
        parser.add_argument('--chunk_size', type=int, default=settings.CHUNK_SIZE)
        parser.add_argument('--seed', type=int, default=42)
        parser.add_argument('--output_dir', type=str, default=os.path.join(settings.MEDIA_ROOT, 'waf_ml'))

    def handle(self, *args, **options):
        self.technology = options['technology']
        self.region = options['region']
        self.chunk_size = options['chunk_size']
        self.extracted_fields = F5_EXTRACTED_FIELDS if self.technology == 'f5' else AVI_EXTRACTED_FIELDS
        self.sampler = EventSampler(options['eval_events'], options['seed'])
        self.totals = Counter()
        self.seen_vs_ips = set()

        start_dt, end_dt = self._resolve_date_range(options)
        inventory_vs_ips = set() if options['skip_coverage'] else self._load_inventory_vs_ips()
        self.elastic_obj = ElasticsearchAPI(region=self.region)
        self.client = self.elastic_obj.elasticsearch_db()

        self._scan_windows(start_dt, end_dt, max(1, options['step_hours']), options['max_hits_per_window'])
        missing_vs_ips = sorted(inventory_vs_ips - self.seen_vs_ips)
        if missing_vs_ips:
            self._cover_missing_vs(missing_vs_ips, start_dt, end_dt)

        quota = options['sample_events'] // 2
        train_rows = []
        for action in ACTIONS[self.technology]:
            selected = self.sampler.select_training(action, quota)
            train_rows.extend(selected)
            if len(selected) < quota:
                self.stdout.write(self.style.WARNING(f'Only {len(selected)} of {quota} {action} events available'))
        self.sampler.rng.shuffle(train_rows)

        os.makedirs(options['output_dir'], exist_ok=True)
        self._write_dataset(train_rows, options['output_dir'], 'train')
        self._write_dataset(self.sampler.eval_rows, options['output_dir'], 'eval')
        self._write_summary(train_rows, inventory_vs_ips)

    def _resolve_date_range(self, options):
        try:
            end_dt = (
                datetime.strptime(options['end_date'], '%Y-%m-%d').replace(tzinfo=timezone.utc)
                if options['end_date']
                else datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
            )
            start_dt = (
                datetime.strptime(options['start_date'], '%Y-%m-%d').replace(tzinfo=timezone.utc)
                if options['start_date']
                else end_dt - timedelta(days=options['days'])
            )
        except ValueError as exc:
            raise CommandError(f'Invalid date: {exc}')
        if start_dt >= end_dt:
            raise CommandError('start_date must be earlier than end_date')
        return start_dt, end_dt

    def _load_inventory_vs_ips(self):
        model = F5Asm if self.technology == 'f5' else AviIwaf
        queryset = model.objects.filter(region__iexact=self.region).order_by()
        vs_ips = {_parse_valid_ip(vs_ip) for vs_ip in queryset.values_list('vs_ip', flat=True).distinct()}
        vs_ips.discard(None)
        return vs_ips

    def _fetch_page(self, elastic_query, page_size, last_sort_values):
        for attempt in range(1, MAX_RETRIES + 1):
            try:
                if last_sort_values is None:
                    result = self.elastic_obj.search(
                        self.client, INDEX_NAME, elastic_query, self.extracted_fields,
                        start=0, page_size=page_size, search_type_field='_source',
                    )
                else:
                    result = self.elastic_obj.search_after(
                        self.client, INDEX_NAME, elastic_query, page_size,
                        self.extracted_fields, last_sort_values, search_type_field='_source',
                    )
                if result:
                    return result.get('hits', {}).get('hits', [])
                error = 'empty response'
            except Exception as exc:
                error = exc
            logger.warning(f'Elasticsearch attempt {attempt}/{MAX_RETRIES} failed: {error}')
            if attempt < MAX_RETRIES:
                time.sleep(5 * attempt)
        raise RuntimeError(f'Elasticsearch failed after {MAX_RETRIES} attempts: {error}')

    def _iter_pages(self, elastic_query, max_hits=None):
        fetched = 0
        last_sort_values = None
        while True:
            page_size = min(self.chunk_size, max_hits - fetched) if max_hits else self.chunk_size
            hits = self._fetch_page(elastic_query, page_size, last_sort_values)
            if hits:
                yield hits
            fetched += len(hits)
            if len(hits) < page_size or (max_hits and fetched >= max_hits):
                return
            last_sort_values = hits[-1].get('sort')
            if not last_sort_values:
                raise CommandError('Elasticsearch hits have no sort values, pagination is not possible')

    def _scan_windows(self, start_dt, end_dt, step_hours, max_hits):
        window_start = start_dt
        while window_start < end_dt:
            window_end = min(window_start + timedelta(hours=1), end_dt)
            elastic_query = get_waf_ml_logs_query(window_start, window_end, technology=self.technology)
            events_before = self.totals['raw_rows']
            try:
                for hits in self._iter_pages(elastic_query, max_hits):
                    self._process_hits(hits, window_start, window_end)
            except RuntimeError as exc:
                if not self.totals['windows_ok']:
                    raise CommandError(f'First window failed: {exc}')
                self.totals['failed_windows'] += 1
                logger.error(f'Window {window_start.isoformat()} failed: {exc}')
            else:
                self.totals['windows_ok'] += 1
            self.stdout.write(f'{window_start.isoformat()}: {self.totals["raw_rows"] - events_before} events')
            window_start += timedelta(hours=step_hours)

    def _cover_missing_vs(self, vs_ips, start_dt, end_dt):
        self.stdout.write(f'Searching events for {len(vs_ips)} VS not seen in the sampled hours')
        for vs_ip in vs_ips:
            for action in ACTIONS[self.technology]:
                elastic_query = get_waf_ml_logs_query(
                    start_dt, end_dt, technology=self.technology, vs_ips=[vs_ip], actions=[action],
                )
                try:
                    for hits in self._iter_pages(elastic_query, MAX_COVERAGE_EVENTS):
                        self._process_hits(hits, start_dt, end_dt, use_for_eval=False)
                except RuntimeError as exc:
                    self.totals['failed_vs_searches'] += 1
                    logger.error(f'Coverage search failed for {vs_ip} ({action}): {exc}')

    def _process_hits(self, hits, start_dt, end_dt, use_for_eval=True):
        rows = []
        for hit in hits:
            row = normalize_hit(hit, technology=self.technology)
            if row is None:
                self.totals['dropped_empty'] += 1
                continue
            # Unusual methods can be an attack signal, so they are flagged instead of dropped
            method = _sanitize_text(row['http_method'])
            row['is_invalid_method'] = int(bool(method) and method.upper() not in VALID_HTTP_METHODS)
            if row['is_invalid_method']:
                row['http_method'] = None
            rows.append(row)
        if not rows:
            return

        df, stats = clean_waf_logs_df(
            pd.DataFrame(rows), start_dt, end_dt, technology=self.technology, exclude_scanners=True,
        )
        self.totals.update(stats)
        if df.empty:
            return

        df['is_invalid_method'] = df['is_invalid_method'].astype(int)
        df['http_method'] = df['http_method'].where(df['is_invalid_method'] == 0, 'INVALID')
        df['local_hour'] = df['timestamp'].dt.tz_convert(REGION_TIMEZONES[self.region]).dt.hour
        self.totals['empty_payload'] += int(df['waf_match_value'].isna().sum())
        self.seen_vs_ips.update(df['vs_ip'].dropna())
        for row in df.to_dict('records'):
            self.sampler.add(row, use_for_eval)

    def _write_dataset(self, rows, output_dir, name):
        if not rows:
            self.stdout.write(self.style.WARNING(f'No events for the {name} dataset'))
            return
        df = pd.DataFrame(rows)
        local_ts = df['timestamp'].dt.tz_convert(REGION_TIMEZONES[self.region])
        df = add_ml_features(df)

        # add_ml_features works in UTC: overwrite the time features with the local time of the region
        df['hour_of_day'] = local_ts.dt.hour
        df['day_of_week'] = local_ts.dt.dayofweek
        df['is_weekend'] = (df['day_of_week'] >= 5).astype(int)
        df['is_business_hours'] = ((df['is_weekend'] == 0) & df['hour_of_day'].between(7, 19)).astype(int)

        df['waf_match_value'] = df['waf_match_value'].str.slice(0, MAX_PAYLOAD_LENGTH)
        df = df.drop(columns=['local_hour'])
        df.insert(0, 'technology', self.technology)
        for column in LABEL_COLUMNS:
            df[column] = ''

        path = os.path.join(output_dir, f'waf_events_{name}_{self.technology}_{self.region}.csv')
        df.to_csv(path, index=False, encoding='utf-8')
        self.stdout.write(f'{name}: {len(df)} events saved to {path}')

    def _write_summary(self, train_rows, inventory_vs_ips):
        clean_rows = self.totals['clean_rows']
        vs_counts = pd.Series(
            [_text(row['vs_name']) or _text(row['vs_ip']) for row in train_rows], dtype=object,
        ).value_counts()
        hour_counts = Counter(row['local_hour'] for row in train_rows)

        self.stdout.write(f'Totals: {dict(self.totals)}')
        self.stdout.write(f'Training events by action: {dict(Counter(row["event_action"] for row in train_rows))}')
        self.stdout.write(f'Training events by local hour: {dict(sorted(hour_counts.items()))}')
        if len(vs_counts):
            self.stdout.write(
                f'Training VS: {len(vs_counts)} (events per VS: min {vs_counts.min()}, '
                f'median {vs_counts.median():.0f}, max {vs_counts.max()})'
            )
        if clean_rows:
            self.stdout.write(f'Events without payload: {100 * self.totals["empty_payload"] / clean_rows:.1f}%')
        if inventory_vs_ips:
            without_events = sorted(inventory_vs_ips - self.seen_vs_ips)
            self.stdout.write(f'Inventory VS without events: {len(without_events)} {without_events[:20]}')

        failures = self.totals['failed_windows'] + self.totals['failed_vs_searches']
        style = self.style.WARNING if failures else self.style.SUCCESS
        self.stdout.write(style(f'Finished with {failures} failed searches'))
