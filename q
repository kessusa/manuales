# EMEAPLAYFLOWS-4038 — Improve the filtering of external VPN

## Qué pide el ticket

- Hoy la categoría **Ext-VPN** del Firewall Rules Review solo mira la acción: si contiene `encrypt`, la regla sale como Ext-VPN.
- El ticket pide comprobar además que la regla tiene una **IP externa** en origen o destino, igual que en EMEAPLAYFLOWS-3159 (reglas con EXT IP).
- "The list of IPs provided in the ticket was updated": la lista de rangos internos del 3159 ha cambiado (ver punto 0).

## Solución

**Ext-VPN** = acción contiene `encrypt` **y** alguna IP externa en source o destination. Las reglas `encrypt` con todas sus IPs internas dejan de salir en la sección External.

Se sigue el mismo patrón que External Routed y File Transfer:

| Pieza | External Routed | External VPN |
|---|---|---|
| Flag en el modelo | `external_routed` | `external_vpn` |
| Condición IP externa | `EXTERNAL_ROUTED_SQL` | **la misma** `EXTERNAL_ROUTED_SQL` |
| Filtro previo (ORM) | exclusiones de section/action | `action__icontains='encrypt'` |
| Cálculo | `playflows_tag` | `playflows_tag`, en el mismo bloque |
| Categoría | `if rule.external_routed` | `if rule.external_vpn` |

No hace falta SQL nuevo: `EXTERNAL_ROUTED_SQL` ya comprueba si una regla tiene alguna IP fuera de los rangos internos. Al reutilizarla, VPN y Routed usan la misma lista.

## Antes de empezar

- Rama: `feature/EMEAPLAYFLOWS-4038-improve-external-vpn-filtering`.
- Este ticket usa el bloque `transaction.atomic()` que llega con el **3989** (File Transfer). Monta la rama encima de la del 3989 o espera a que se mergee.

---

## 0. Lista de IPs actualizada — `utils/sql_filter.py`

**Dónde:** `INTERNAL_CIDR_RANGES`.

**Qué hacer:** compara la lista actual con la que figura ahora en EMEAPLAYFLOWS-3159 y actualízala.

**Por qué:** External Routed y External VPN dependen de esta lista. Si está desactualizada, una IP interna se cuenta como externa (o al revés).

**Ojo:** cambiar esta lista también cambia qué reglas salen como Ext-Routed. Es lo esperado, pero menciónalo en el comentario del ticket.

---

## 1. Modelo — `rss/models.py`

**Dónde:** en `PlayflowsRule`, debajo de `external_routed` y `file_transfer`.

```python
external_vpn = models.BooleanField(default=False)
```

**Migración:**

```bash
python manage.py makemigrations rss -n playflows_rule_external_vpn
python manage.py migrate
```

**Por qué:** igual que los otros flags, el cálculo se hace una vez en el sync y las categorías solo leen un booleano.

---

## 2. Cálculo — `rss/management/commands/playflows_tag.py`

### 2.1 Bloque nuevo

**Dónde:** después del logout, junto a `# # File transfer rules` y `# # External routed rules`, antes del `with transaction.atomic():`.

```python
        # # External VPN rules
        external_vpn_ids = list(
            PlayflowsRule.objects.filter(
                tag__region=region,
                action__icontains='encrypt'
            ).extra(where=[EXTERNAL_ROUTED_SQL]).distinct().values_list('rule_id', flat=True)
        )
```

**Qué hace:**
- `action__icontains='encrypt'`: el criterio que ya existía para VPN.
- `.extra(where=[EXTERNAL_ROUTED_SQL])`: lo nuevo. Solo se quedan las reglas con alguna IP externa.
- Se convierte a lista para liberar el cursor, como en los otros bloques.

### 2.2 Reset y marcado por lotes

**Dónde:** sustituye el `with transaction.atomic():` del 3989 por este (se añaden `external_vpn=False` y el tercer bucle):

```python
        BATCH_SIZE = 1000
        with transaction.atomic():
            PlayflowsRule.objects.filter(tag__region=region).update(
                external_routed=False,
                file_transfer=False,
                external_vpn=False
            )
            for i in range(0, len(ids_to_update), BATCH_SIZE):
                batch = ids_to_update[i: i + BATCH_SIZE]
                PlayflowsRule.objects.filter(rule_id__in=batch).update(external_routed=True)
            for i in range(0, len(file_transfer_ids), BATCH_SIZE):
                batch = file_transfer_ids[i: i + BATCH_SIZE]
                PlayflowsRule.objects.filter(rule_id__in=batch).update(file_transfer=True)
            for i in range(0, len(external_vpn_ids), BATCH_SIZE):
                batch = external_vpn_ids[i: i + BATCH_SIZE]
                PlayflowsRule.objects.filter(rule_id__in=batch).update(external_vpn=True)
```

**Por qué:**
- El reset a `False` hace que una regla deje de ser Ext-VPN si cambian su acción o sus IPs.
- El `atomic` evita que, mientras se recalcula, alguien vea la región con todos los flags a `False`.
- Los lotes mantienen el `BATCH_SIZE = 1000` que ya usáis.

---

## 3. Categorías

**Dónde:** en los dos `get_rule_categories`:
- `rss/management/commands/playflows_rules_categories.py`
- `rss/management/commands/playflows_tag.py`

Antes:

```python
    if "encrypt" in action_lower:
        rule_categories.append("Ext-VPN")
```

Después:

```python
    if rule.external_vpn:
        rule_categories.append("Ext-VPN")
```

**Por qué:** Ext-VPN ya no decide por la acción, sino por el flag (acción `encrypt` + IP externa). El número de categorías no cambia, así que el docstring se queda igual.

**No tocar:** `rule_categories` (página Firewall) tiene `Action=Encrypt`. Es otra página y otra categoría; el ticket no la menciona.

**Efecto esperado:** en la primera ejecución de `playflows_rules_categories`, las reglas `encrypt` sin IP externa pierden Ext-VPN y generan una entrada en `PlayflowsRuleCategoryHistory`.

---

## 4. Tests

**Dónde:** `rss/tests/test_playflows_external_vpn.py`.

```python
from types import SimpleNamespace

from django.test import SimpleTestCase

from rss.management.commands.playflows_rules_categories import get_rule_categories


def build_rule(**overrides):
    values = {
        'fk_rule_content': SimpleNamespace(all=lambda: []),
        'action': 'encrypt',
        'status': 'enable',
        'hits': 10,
        'fp_rule': False,
        'tag': SimpleNamespace(tag_name='EMEA_UK_PRD_DMZE_APP'),
        'source': [],
        'destination': [],
        'external_routed': False,
        'file_transfer': False,
        'external_vpn': False,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


class ExternalVpnCategoryTests(SimpleTestCase):

    def test_encrypt_with_external_ip_is_ext_vpn(self):
        categories = get_rule_categories(build_rule(external_vpn=True))
        self.assertIn('Ext-VPN', categories)

    def test_encrypt_without_external_ip_is_not_ext_vpn(self):
        categories = get_rule_categories(build_rule())
        self.assertNotIn('Ext-VPN', categories)
```

**Por qué:** comprueban que solo las VPN con IP externa salen como Ext-VPN, sin base de datos.

```bash
python manage.py test rss.tests.test_playflows_external_vpn
```

---

## 5. Validación en STG

```bash
python manage.py playflows_tag --region emea
python manage.py shell
```

```python
from rss.models import PlayflowsRule

rules = PlayflowsRule.objects.filter(tag__region='emea')

# Old behaviour: every encrypt rule
rules.filter(action__icontains='encrypt').count()

# New behaviour: must be lower than or equal to the previous one
rules.filter(external_vpn=True).count()

# Must be 0: an external VPN rule always has an encrypt action
rules.filter(external_vpn=True).exclude(action__icontains='encrypt').count()

# Spot check discarded rules: all IPs should be internal
for rule in rules.filter(action__icontains='encrypt', external_vpn=False)[:5]:
    print(rule.tag.tag_name, rule.source, rule.destination)
```

```bash
python manage.py playflows_rules_categories --region emea
```

En la página, el filtro Ext-VPN debe mostrar el segundo número, no el primero.

---

## 6. Comentario para Jira

**Input**
- Playflows rules synced by `playflows_tag --region <region>` (fields: action, source, destination).
- Internal ranges `INTERNAL_CIDR_RANGES`, updated with the list from EMEAPLAYFLOWS-3159.

**Output**
- New field `PlayflowsRule.external_vpn` (boolean, migration added).
- "Ext-VPN" now only includes encrypt rules with at least one external IP. Encrypt rules with only internal IPs are no longer shown as External.

**Logic**
1. A rule is Ext-VPN when its action contains `encrypt` **and** its source or destination has at least one IP outside the internal ranges.
2. The external IP check reuses the External Routed SQL condition (`EXTERNAL_ROUTED_SQL`), so both use the same internal ranges.
3. On each run the flag is reset and recalculated inside one transaction.

**How to test**
1. `python manage.py migrate`
2. `python manage.py test rss.tests.test_playflows_external_vpn` → all tests pass.
3. In STG: `python manage.py playflows_tag --region emea`
4. Results (EMEA): encrypt rules = X, Ext-VPN = Y (Y ≤ X), Ext-VPN without encrypt = 0.
5. `python manage.py playflows_rules_categories --region emea` and check the "Ext-VPN" filter in the Firewall Rules Review.

Sustituye X e Y por los números reales de STG antes de publicarlo.

---

## Pendiente de confirmar con quien abrió el ticket

- **Qué lista ha cambiado.** Que "the list of IPs was updated" se refiere a los rangos internos del 3159.
- **Exclusiones.** Routed excluye las secciones `NETSEC:`, `INFRA:`, RED BUTTON y END DROP. VPN no las aplica. Confirma si también deben quedar fuera.

## Checklist

- [ ] Rama `feature/EMEAPLAYFLOWS-4038-...` (encima del 3989 si no está mergeado)
- [ ] `INTERNAL_CIDR_RANGES` actualizado
- [ ] Campo `external_vpn` + migración
- [ ] Bloque `# # External VPN rules` + reset y lotes en `playflows_tag`
- [ ] Ext-VPN en los dos `get_rule_categories`
- [ ] Tests en verde
- [ ] Validación en STG con números reales
- [ ] Comentario de Jira publicado
