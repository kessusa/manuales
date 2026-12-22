import ipaddress
import json
import logging
import re
from bisect import bisect_left
from datetime import datetime
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db.models import Q
from openpyxl import Workbook, load_workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from rss.models import PlayflowsRule
from utils.sql_filter import INTERNAL_CIDR_RANGES

logger = logging.getLogger(__name__)

REGIONS = ['emea', 'cis', 'amer', 'apac']

# Same conditions as the "External Rules Type" filter in FirewallRulesReviewListView.
# VPN and NAT rules carry their own action (encrypt / nat), so "accept" is only required on the other two.
EXTERNAL_RULE_TYPES = [
    ('NAT', Q(action__icontains='nat')),
    ('VPN', Q(external_vpn=True)),
    ('ROUTED', Q(external_routed=True, action__icontains='accept')),
    ('FILE TRANSFER', Q(file_transfer=True, action__icontains='accept')),
]
BLOCKING_ACTIONS = Q(action__icontains='drop') | Q(action__icontains='deny') | Q(action__icontains='reject')

# Flags already represented by the "External Rule Type" column
EXCLUDED_FIELDS = {'external_routed', 'external_vpn', 'file_transfer'}

MAPPING_CIDR_HEADER = 'CIDR'
MAPPING_INFO_HEADER = 'Where match'
MAPPING_CIDR_INDEX = 0  # Column A
MAPPING_INFO_INDEX = 3  # Column D

NOT_FOUND = 'Not found'
MAX_CONTAINED_MATCHES = 10
EXCEL_CELL_LIMIT = 32767
TRUNCATED_SUFFIX = '\n... [truncated]'
ILLEGAL_CHARACTERS = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f]')
MAX_ROW_LINES = 8
LINE_HEIGHT = 15

HEADER_FILL = PatternFill('solid', fgColor='00875A')
SECTION_FILL = PatternFill('solid', fgColor='D9EAD3')
CELL_ALIGNMENT = Alignment(vertical='top', wrap_text=True)


def parse_networks(value):
    """Return the networks of an IP, subnet or 'start-end' range. Names and 'any' return an empty list."""
    text = str(value).strip()
    try:
        if '-' in text:
            start, end = [ipaddress.ip_address(part.strip()) for part in text.split('-', 1)]
            return list(ipaddress.summarize_address_range(start, end))
        return [ipaddress.ip_network(text, strict=False)]
    except (ValueError, TypeError):
        return []


def as_list(value):
    """Normalise a JSON field that can be a list, a single value, a JSON string or null."""
    if isinstance(value, str) and value.strip().startswith('['):
        try:
            value = json.loads(value)
        except ValueError:
            pass
    if value in (None, ''):
        return []
    return value if isinstance(value, (list, tuple)) else [value]


class ThirdPartyMapping:
    """CIDR -> third party info lookup: exact match, then smallest parent subnet, then contained CIDRs."""

    def __init__(self, entries, internal_ranges=()):
        self.info_by_network = {}
        self.cache = {}
        self.internal_networks = [ipaddress.ip_network(cidr, strict=False) for cidr in internal_ranges]
        for cidr, info in entries:
            for network in parse_networks(cidr):
                infos = self.info_by_network.setdefault(network, [])
                if info and info not in infos:
                    infos.append(info)
        self.networks_by_version = {
            version: sorted(network for network in self.info_by_network if network.version == version)
            for version in (4, 6)
        }
        self.prefixes_by_version = {
            version: sorted({network.prefixlen for network in networks}, reverse=True)
            for version, networks in self.networks_by_version.items()
        }

    def __len__(self):
        return len(self.info_by_network)

    def get_info(self, network):
        return ' | '.join(self.info_by_network[network]) or 'No info in mapping'

    def is_internal(self, network):
        if network.is_private:
            return True
        return any(
            network.version == internal.version and network.subnet_of(internal)
            for internal in self.internal_networks
        )

    def find_parent(self, network):
        for prefix in self.prefixes_by_version[network.version]:
            if prefix < network.prefixlen:
                parent = network.supernet(new_prefix=prefix)
                if parent in self.info_by_network:
                    return parent
        return None

    def find_contained(self, network):
        networks = self.networks_by_version[network.version]
        contained = []
        for candidate in networks[bisect_left(networks, network):]:
            if candidate.network_address > network.broadcast_address:
                break
            contained.append(candidate)
        return contained

    def describe_network(self, network):
        """Return the info lines of a network. Internal networks without a match return nothing."""
        if network.prefixlen == 0:
            return [f'{network} -> Any']
        if network in self.info_by_network:
            return [f'{network} -> {self.get_info(network)}']
        parent = self.find_parent(network)
        if parent:
            return [f'{network} -> [in {parent}] {self.get_info(parent)}']
        contained = self.find_contained(network)
        if contained:
            lines = [
                f'{network} -> [contains {child}] {self.get_info(child)}'
                for child in contained[:MAX_CONTAINED_MATCHES]
            ]
            if len(contained) > MAX_CONTAINED_MATCHES:
                lines.append(f'{network} -> +{len(contained) - MAX_CONTAINED_MATCHES} more CIDRs in mapping')
            return lines
        if self.is_internal(network):
            return []
        return [f'{network} -> {NOT_FOUND}']

    def describe(self, value):
        """Return the third party info of every IP/subnet in a rule source or destination."""
        lines = []
        for item in as_list(value):
            key = str(item)
            if key not in self.cache:
                self.cache[key] = [
                    line for network in parse_networks(key) for line in self.describe_network(network)
                ]
            lines.extend(self.cache[key])
        return '\n'.join(dict.fromkeys(lines))


def read_mapping(file_path, sheet_name=None):
    """Read columns A (CIDR) and D (Where match) from the external IPs workbook."""
    workbook = load_workbook(file_path, read_only=True, data_only=True)
    try:
        if sheet_name and sheet_name not in workbook.sheetnames:
            raise CommandError(f'Sheet "{sheet_name}" not found. Available sheets: {workbook.sheetnames}')
        for name in [sheet_name] if sheet_name else workbook.sheetnames:
            rows = workbook[name].iter_rows(values_only=True)
            header = [str(cell or '').strip() for cell in next(rows, ())]
            if (
                len(header) > MAPPING_INFO_INDEX
                and header[MAPPING_CIDR_INDEX] == MAPPING_CIDR_HEADER
                and header[MAPPING_INFO_INDEX] == MAPPING_INFO_HEADER
            ):
                return [
                    (row[MAPPING_CIDR_INDEX], str(row[MAPPING_INFO_INDEX] or '').strip())
                    for row in rows
                    if len(row) > MAPPING_INFO_INDEX and row[MAPPING_CIDR_INDEX]
                ]
    finally:
        workbook.close()
    raise CommandError(
        f'No sheet with "{MAPPING_CIDR_HEADER}" in column A and "{MAPPING_INFO_HEADER}" in column D'
    )


def get_report_columns():
    """Return (header, getter) for each rule column. Edit here to match the page columns and order."""
    columns = [('Tag Name', lambda rule: rule.tag.tag_name)]
    for field in PlayflowsRule._meta.concrete_fields:
        if not field.is_relation and field.name not in EXCLUDED_FIELDS:
            columns.append((
                field.name.replace('_', ' ').title(),
                lambda rule, name=field.name: getattr(rule, name),
            ))
    return columns


def format_value(value):
    """Convert a rule value into a safe Excel value."""
    if value is None:
        return ''
    if isinstance(value, bool):
        return 'YES' if value else 'NO'
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, datetime):
        return value.strftime('%Y-%m-%d %H:%M')
    if isinstance(value, dict):
        value = json.dumps(value, ensure_ascii=False)
    elif isinstance(value, (list, tuple)):
        value = '\n'.join(str(item) for item in value)
    text = ILLEGAL_CHARACTERS.sub('', str(value))
    if len(text) > EXCEL_CELL_LIMIT:
        text = text[:EXCEL_CELL_LIMIT - len(TRUNCATED_SUFFIX)] + TRUNCATED_SUFFIX
    return text


class Command(BaseCommand):
    help = 'Export the accepted external rules with third party info, one sheet per region split by external rule type'

    def add_arguments(self, parser):
        parser.add_argument('--mapping', required=True, help='Path of the External Firewall IPS List workbook')
        parser.add_argument('--mapping-sheet', help='Sheet to read (default: the one with CIDR / Where match)')
        parser.add_argument('--region', nargs='+', choices=REGIONS, default=REGIONS)
        parser.add_argument('--output', help='Report path (default: MEDIA_ROOT/firewall/external_rules_tp_<date>.xlsx)')

    def handle(self, *args, **options):
        mapping_path = Path(options['mapping'])
        if not mapping_path.is_file():
            raise CommandError(f'Mapping file not found: {mapping_path}')

        mapping = ThirdPartyMapping(read_mapping(mapping_path, options['mapping_sheet']), INTERNAL_CIDR_RANGES)
        self.stdout.write(f'Mapping loaded: {len(mapping)} CIDRs')

        output_path = Path(options['output'] or self.get_default_output())
        output_path.parent.mkdir(parents=True, exist_ok=True)

        workbook = Workbook(write_only=True)
        columns = get_report_columns()
        for region in options['region']:
            self.write_region_sheet(workbook, region, columns, mapping)
        workbook.save(str(output_path))

        logger.info(f'External rules TP report generated: {output_path}')
        self.stdout.write(self.style.SUCCESS(f'Report generated: {output_path}'))

    @staticmethod
    def get_default_output():
        file_name = f'external_rules_tp_{datetime.now():%Y%m%d_%H%M}.xlsx'
        return Path(settings.MEDIA_ROOT) / 'firewall' / file_name

    @staticmethod
    def get_rules(region, type_filter):
        return (
            PlayflowsRule.objects
            .filter(type_filter, tag__region=region, deleted=False)
            .exclude(BLOCKING_ACTIONS)
            .select_related('tag')
            .order_by('tag__tag_name', 'pk')
        )

    def write_region_sheet(self, workbook, region, columns, mapping):
        sheet = workbook.create_sheet(title=region.upper())
        sheet.freeze_panes = 'C2'
        headers = ['External Rule Type'] + [header for header, _ in columns]
        headers += ['Source TP Info', 'Destination TP Info']
        for index, header in enumerate(headers, start=1):
            sheet.column_dimensions[get_column_letter(index)].width = 70 if header.endswith('TP Info') else 24
        sheet.append([
            self.build_cell(sheet, header, font=Font(bold=True, color='FFFFFF'), fill=HEADER_FILL)
            for header in headers
        ])

        row_number = 1
        for type_name, type_filter in EXTERNAL_RULE_TYPES:
            rules = self.get_rules(region, type_filter)
            total = rules.count()
            self.stdout.write(f'{region.upper()} - {type_name}: {total} rules')

            title = f'{type_name} ({total} rules)'
            sheet.append([
                self.build_cell(sheet, title if index == 0 else '', font=Font(bold=True), fill=SECTION_FILL)
                for index in range(len(headers))
            ])
            row_number += 1

            for rule in rules.iterator(chunk_size=1000):
                values = [type_name] + [getter(rule) for _, getter in columns]
                values += [mapping.describe(rule.source), mapping.describe(rule.destination)]
                values = [format_value(value) for value in values]
                row_number += 1
                lines = max(str(value).count('\n') + 1 for value in values)
                sheet.row_dimensions[row_number].height = min(lines, MAX_ROW_LINES) * LINE_HEIGHT
                sheet.append([self.build_cell(sheet, value) for value in values])
        sheet.auto_filter.ref = f'A1:{get_column_letter(len(headers))}{row_number}'

    @staticmethod
    def build_cell(sheet, value, font=None, fill=None):
        cell = WriteOnlyCell(sheet, value=value)
        if isinstance(value, str):
            cell.data_type = 's'  # Never evaluate rule text as a formula
        cell.alignment = CELL_ALIGNMENT
        if font:
            cell.font = font
        if fill:
            cell.fill = fill
        return cell
