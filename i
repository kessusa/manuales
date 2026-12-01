        else:
            q = Q(fk_fp_rule__isnull=False) | Q(action__icontains='nat') | Q(external_vpn=True) | Q(
                external_routed=True) | Q(file_transfer=True) | Q(status='disable') | Q(hits=0) | Q(hits__isnull=True)
