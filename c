import ipaddress
import logging
import os
from datetime import datetime, timedelta, timezone

import pandas as pd
from django.conf import settings
from django.core.management.base import BaseCommand

from API_cnx.elasticsearch_api import ElasticsearchAPI
from hosting.models import AviIwaf, F5Asm
from utils.elasticsearch_filters import get_waf_ml_logs_query

logger = logging.getLogger('rss')

INDEX_NAME = 'csirt-*-ips-*'
ACTIONS = {'avi': ['rejected', 'flagged'], 'f5': ['blocked', 'alerted']}

# Output column -> Elasticsearch field
AVI_FIELDS = {
    'timestamp': '@timestamp',
    'client_ip': 'original_client_ip',
    'source_ip': 'source.ip',
    'x_forwarded_for': 'http.request.x_forwarded_for',
    'vs_ip': 'waf.vs.ip',
    'vs_name': 'waf.vs.name',
    'url_domain': 'url.domain',
    'url_path': 'url.path',
    'http_method': 'http.request.method',
    'user_agent': 'user_agent.original',
    'event_action': 'event.action',
    'request_id': 'avi.request_id',
    'waf_rule_id': 'waf.rule.id',
    'waf_rule_name': 'waf.rule.name',
    'waf_rule_group': 'waf.rule.group',
    'waf_rule_description': 'waf.rule.description',
    'waf_match_element': 'avi.waf_log.rule_logs',
    'waf_match_value': 'waf.rule.match_value',
}
F5_FIELDS = {
    'timestamp': '@timestamp',
    'client_ip': 'http.request.header.f5_clientip',
    'source_ip': 'source.ip',
    'x_forwarded_for': 'http.request.header.x_forwarded_for',
    'vs_ip': 'destination.ip',
    'vs_name': 'f5.vs_name',
    'policy_name': 'f5.policy_name',
    'url_path': 'url.path',
    'http_method': 'http.request.method',
    'http_status_code': 'http.response.status_code',
    'user_agent': 'user_agent.original',
    'event_action': 'f5.request_status',
    'request_id': 'f5.supportid',
    'waf_rule_id': 'f5.sig_ids',
    'waf_rule_name': 'f5.sig_names',
    'staged_rule_id': 'f5.staged_sig_ids',
    'staged_rule_name': 'f5.staged_sig_names',
    'waf_rule_group': 'f5.attack_type',
    'waf_rule_description': 'f5.violations',
    'waf_match_element': 'f5.sub_violations',
    'waf_match_value': 'url.query',
    'violation_rating': 'f5.violation_rating',
}
FIELDS = {'avi': AVI_FIELDS, 'f5': F5_FIELDS}

NULL_LIKE_VALUES = ['', 'none', 'null', 'nan', 'n/a', '-']
WAF_ENGINE_ERRORS = 'regex execution limit exceeded|processing stopped|processing aborted:'
QUALYS_SCANNER_NETWORKS = (
    ipaddress.ip_network('144.24.249.196/31'),
    ipaddress.ip_network('154.59.121.0/24'),
    ipaddress.ip_network('64.39.96.0/20'),
    ipaddress.ip_network('139.87.112.0/23'),
)

MAX_HITS_PER_WINDOW = 100000
MAX_HITS_PER_MISSING_VS = 200
MAX_EVENTS_PER_VS_AND_WINDOW = 5
MAX_EVENTS_PER_SIGNATURE = 3
MAX_PAYLOAD_LENGTH = 2000
RANDOM_SEED = 42


def get_nested_value(source, dotted_key):
    if dotted_key in source:
        return source[dotted_key]
    value = source
    for part in dotted_key.split('.'):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def get_match_elements(rule_logs):
    rule_logs = [rule_logs] if isinstance(rule_logs, dict) else rule_logs or []
    elements = []
    for rule_log in rule_logs:
        matches = rule_log.get('matches') or []
        matches = [matches] if isinstance(matches, dict) else matches
        elements.extend(match['match_element'] for match in matches if match.get('match_element'))
    return sorted(set(elements))


def normalize_hit(hit, technology):
    row = {column: get_nested_value(hit['_source'], field) for column, field in FIELDS[technology].items()}
    if technology == 'avi':
        row['waf_match_element'] = get_match_elements(row['waf_match_element'])
    return {
        column: ','.join(str(item) for item in value) if isinstance(value, list) else value
        for column, value in row.items()
    }


def is_qualys_ip(value):
    try:
        ip_obj = ipaddress.ip_address(value.split(',')[0].strip())
    except ValueError:
        return False
    return any(ip_obj in network for network in QUALYS_SCANNER_NETWORKS)


def clean_events(hits, technology):
    df = pd.DataFrame([normalize_hit(hit, technology) for hit in hits], columns=list(FIELDS[technology]))

    # Every value is handled as clean text, using '' for missing values
    for column in df.columns:
        df[column] = df[column].fillna('').astype(str).str.replace(r'[\r\n\t\x00]+', ' ', regex=True).str.strip()
        df[column] = df[column].mask(df[column].str.lower().isin(NULL_LIKE_VALUES), '')

    if technology == 'f5':
        for column in ('waf_rule_id', 'waf_rule_name'):
            staged_column = column.replace('waf_', 'staged_')
            df[column] = df[column].mask(df[column] == '', df[staged_column])
            df[column] = df[column].mask(df[column] == '', df['waf_rule_description'])
        df = df.drop(columns=['staged_rule_id', 'staged_rule_name'])
    df['client_ip'] = df['client_ip'].mask(df['client_ip'] == '', df['source_ip'])
    df['event_action'] = df['event_action'].str.lower()
    df['vs'] = df['vs_name'].mask(df['vs_name'] == '', df['vs_ip'])
    df['hour'] = pd.to_datetime(df['timestamp'], utc=True, errors='coerce').dt.hour

    # Remove malformed events and WAF engine errors
    is_valid = df['hour'].notna() & (df[['client_ip', 'vs', 'waf_rule_id']] != '').all(axis=1)
    is_engine_error = df['waf_rule_description'].str.lower().str.contains(WAF_ENGINE_ERRORS)
    df = df[is_valid & ~is_engine_error].copy()
    df['hour'] = df['hour'].astype(int)

    df['is_scanner'] = (
        df['user_agent'].str.lower().str.contains('qualys')
        | df['client_ip'].map(is_qualys_ip).astype(bool)
        | df['x_forwarded_for'].map(is_qualys_ip).astype(bool)
    ).astype(int)

    # Events with the same signature are almost identical
    path_shape = df['url_path'].str.replace(r'[0-9a-fA-F-]{16,}|\d+', '0', regex=True)
    payload_shape = df['waf_match_value'].str.replace(r'[^\W\d_]+', 'a', regex=True)
    payload_shape = payload_shape.str.replace(r'\d+', '0', regex=True).str.slice(0, 100)
    df['signature'] = (
        df['vs'] + '|' + df['waf_rule_id'] + '|' + path_shape + '|' + df['waf_match_element'] + '|' + payload_shape
    )
    df['waf_match_value'] = df['waf_match_value'].str.slice(0, MAX_PAYLOAD_LENGTH)
    return df


def reduce_events(df):
    """Keep a few different events per action and VS, so noisy VS do not dominate."""
    df = df.sample(frac=1, random_state=RANDOM_SEED).drop_duplicates(['event_action', 'signature'])
    return df.groupby(['is_scanner', 'event_action', 'vs']).head(MAX_EVENTS_PER_VS_AND_WINDOW)


def select_events(df, total, actions):
    """Select the same number of events per action, taking turns between VS and hours."""
    df = df.sample(frac=1, random_state=RANDOM_SEED)
    df = df[df.groupby('signature').cumcount() < MAX_EVENTS_PER_SIGNATURE]
    selected = []
    for action in actions:
        action_df = df[df['event_action'] == action]
        for turn_columns in (['vs', 'hour'], ['vs']):
            action_df = action_df.assign(turn=action_df.groupby(turn_columns).cumcount())
            action_df = action_df.sort_values('turn', kind='mergesort')
        selected.append(action_df.head(total // len(actions)))
    return pd.concat(selected).drop(columns='turn')


# waf_logs_preprocess
class Command(BaseCommand):
    help = 'Extract a diverse sample of WAF events (all VS and hours) to be labeled by an LLM'

    def add_arguments(self, parser):
        parser.add_argument('--region', type=str, default='emea', choices=['emea', 'apac', 'amer'])
        parser.add_argument('--technology', type=str, default='all', choices=['all', 'avi', 'f5'])
        parser.add_argument('--days', type=int, default=120, help='Lookback window in days')
        parser.add_argument('--step_hours', type=int, default=25, help='Read 1 hour of logs every N hours')
        parser.add_argument('--train_events', type=int, default=10000, help='Events per technology')
        parser.add_argument('--scanner_events', type=int, default=1000, help='Extra Qualys events for training')
        parser.add_argument('--eval_events', type=int, default=1000, help='Random events to evaluate the model')
        parser.add_argument('--skip_missing_vs', action='store_true', help='Do not search VS without sampled events')

    def handle(self, *args, **options):
        technologies = ['avi', 'f5'] if options['technology'] == 'all' else [options['technology']]
        self.elastic_obj = ElasticsearchAPI(region=options['region'])
        self.client = self.elastic_obj.elasticsearch_db()

        for technology in technologies:
            self.stdout.write(f'Extracting {technology} events for {options["region"]}')
            self.extract_technology(technology, options)

    def fetch_hits(self, elastic_query, technology, max_hits):
        extracted_fields = list(FIELDS[technology].values())
        page_size = min(settings.CHUNK_SIZE, max_hits)
        try:
            result = self.elastic_obj.search(
                self.client, INDEX_NAME, elastic_query, extracted_fields,
                start=0, page_size=page_size, search_type_field='_source',
            )
            page = result['hits']['hits']
            hits = list(page)
            while len(page) == page_size and len(hits) < max_hits:
                result = self.elastic_obj.search_after(
                    self.client, INDEX_NAME, elastic_query, page_size,
                    extracted_fields, page[-1]['sort'], search_type_field='_source',
                )
                page = result['hits']['hits']
                hits.extend(page)
        except Exception as exc:
            logger.error(f'Elasticsearch search failed for {technology}: {exc}')
            self.failed_searches += 1
            return []
        return hits

    def extract_technology(self, technology, options):
        self.failed_searches = 0
        end_date = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
        start_date = end_date - timedelta(days=options['days'])
        train_dfs, eval_dfs, seen_vs_ips = [], [], set()

        # 1. Read 1 hour of logs every step_hours (25 by default, to rotate through the 24 hours)
        window_start = start_date
        while window_start < end_date:
            elastic_query = get_waf_ml_logs_query(
                window_start, window_start + timedelta(hours=1), technology=technology,
            )
            hits = self.fetch_hits(elastic_query, technology, MAX_HITS_PER_WINDOW)
            df = clean_events(hits, technology)
            self.stdout.write(f'{window_start:%Y-%m-%d %H:%M}: {len(hits)} events, {len(df)} valid')

            # 1 out of 5 signatures is only used for evaluation, so the model is tested with unseen events
            is_eval = pd.util.hash_pandas_object(df['signature'], index=False) % 5 == 0
            eval_dfs.append(df[is_eval & (df['is_scanner'] == 0)].sample(frac=0.1, random_state=RANDOM_SEED))
            train_dfs.append(reduce_events(df[~is_eval]))
            seen_vs_ips.update(df['vs_ip'])
            window_start += timedelta(hours=options['step_hours'])

        # 2. Search the whole period for the VS that had no events in those hours
        if not options['skip_missing_vs']:
            model = AviIwaf if technology == 'avi' else F5Asm
            vs_ips = model.objects.filter(region__iexact=options['region']).values_list('vs_ip', flat=True)
            missing_vs_ips = sorted({vs_ip.strip() for vs_ip in vs_ips if vs_ip} - seen_vs_ips)
            self.stdout.write(f'Searching events for {len(missing_vs_ips)} VS without sampled events')
            for vs_ip in missing_vs_ips:
                elastic_query = get_waf_ml_logs_query(start_date, end_date, technology=technology, vs_ips=[vs_ip])
                hits = self.fetch_hits(elastic_query, technology, MAX_HITS_PER_MISSING_VS)
                df = clean_events(hits, technology)
                is_eval = pd.util.hash_pandas_object(df['signature'], index=False) % 5 == 0
                train_dfs.append(reduce_events(df[~is_eval]))

        # 3. Select the final events
        train_df = pd.concat(train_dfs)
        eval_df = pd.concat(eval_dfs)
        if train_df.empty:
            self.stdout.write(self.style.ERROR(f'No {technology} events found, files not saved. Check the logs'))
            return
        is_scanner = train_df['is_scanner'] == 1
        train_df = pd.concat([
            select_events(train_df[~is_scanner], options['train_events'], ACTIONS[technology]),
            select_events(train_df[is_scanner], options['scanner_events'], ACTIONS[technology]),
        ])
        eval_df = eval_df.sample(min(options['eval_events'], len(eval_df)), random_state=RANDOM_SEED)

        self.save_events(train_df, 'train', technology, options['region'])
        self.save_events(eval_df, 'eval', technology, options['region'])
        if self.failed_searches:
            self.stdout.write(self.style.WARNING(f'{self.failed_searches} searches failed, check the logs'))

    def save_events(self, df, name, technology, region):
        output_dir = os.path.join(settings.MEDIA_ROOT, 'waf_ml')
        os.makedirs(output_dir, exist_ok=True)
        output_path = os.path.join(output_dir, f'waf_events_{name}_{technology}_{region}.csv')

        df = df.sample(frac=1, random_state=RANDOM_SEED)
        df = df.assign(llm_label='', llm_confidence='', llm_reason='')
        df.drop(columns=['vs', 'signature']).to_csv(output_path, index=False, encoding='utf-8')

        self.stdout.write(self.style.SUCCESS(f'{len(df)} {name} events saved to {output_path}'))
        self.stdout.write(f'  By action: {df["event_action"].value_counts().to_dict()}')
        self.stdout.write(f'  By hour (UTC): {df["hour"].value_counts().sort_index().to_dict()}')
        self.stdout.write(f'  Different VS: {df["vs"].nunique()}')
        self.stdout.write(f'  Qualys events: {df["is_scanner"].sum()}')
        self.stdout.write(f'  Without payload: {(df["waf_match_value"] == "").sum()}')
