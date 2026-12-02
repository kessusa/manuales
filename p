import csv
import logging
from datetime import datetime
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from API_cnx.inetportal_jeremie import InetPortalV2

logger = logging.getLogger(__name__)

VIP_INVENTORY_HEADERS = [
    'vip_name',
    'vip_ip',
    'vip_ports',
    'vip_enabled',
    'pool_name',
    'pool_status',
    'pool_server_ip',
    'pool_server_port',
    'pool_server_status',
]


class Command(BaseCommand):
    help = 'Export ALL INET load balancer VIPs with VIP IP/ports and pool servers IP/port/status to CSV'

    def add_arguments(self, parser):
        parser.add_argument('--techno', default='all', help="INET techno filter (default: 'all')")
        parser.add_argument('--page-size', type=int, default=100)
        parser.add_argument('--start-page', type=int, default=0, help='Resume from this page (appends to --output)')
        parser.add_argument('--output', default=None, help='CSV path (default: MEDIA_ROOT/inet/vip_inventory_<ts>.csv)')

    def handle(self, *args, **options):
        start_page = options['start_page']
        output_path = Path(options['output'] or self.default_output_path())
        output_path.parent.mkdir(parents=True, exist_ok=True)

        resume = start_page > 0 and output_path.exists()
        inet_obj = InetPortalV2()
        vip_count = 0
        row_count = 0
        last_page = None

        # Rows are written page by page, so a failure keeps everything exported so far
        with output_path.open('a' if resume else 'w', newline='', encoding='utf-8') as csv_file:
            writer = csv.DictWriter(csv_file, fieldnames=VIP_INVENTORY_HEADERS)
            if not resume:
                writer.writeheader()

            try:
                for page, data in inet_obj.iter_loadbalancer_pages(
                    techno=options['techno'], page_size=options['page_size'], start_page=start_page
                ):
                    rows = inet_obj.get_vip_inventory_rows(data)
                    writer.writerows(rows)
                    csv_file.flush()

                    last_page = page
                    vip_count += len(data)
                    row_count += len(rows)
                    logger.info(f'INET Portal: page {page} -> {len(data)} VIPs (total {vip_count})')
            except RuntimeError as exc:
                failed_page = start_page if last_page is None else last_page + 1
                raise CommandError(
                    f'{exc}. {vip_count} VIPs / {row_count} rows saved in {output_path}. '
                    f'Resume with: --start-page {failed_page} --output "{output_path}"'
                )

        message = f'{vip_count} VIPs, {row_count} rows written to {output_path}'
        logger.info(message)
        self.stdout.write(self.style.SUCCESS(message))

    @staticmethod
    def default_output_path():
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        return Path(settings.MEDIA_ROOT) / 'inet' / f'vip_inventory_{timestamp}.csv'
