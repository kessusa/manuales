# `playflows_groups_update`: cambios para el borrado lógico de grupos y tags

Archivo: `rss/management/commands/playflows_groups_update.py`

Este documento recoge **los cambios pendientes del comando** y **el porqué de cada uno**. El objetivo es que nunca se borre un grupo de la base de datos de verdad. Cuando un grupo o un tag desaparece, el grupo se marca con `deleted=True`. Así se guarda el historial y, si vuelve a aparecer en Playflows, se recupera.

---

## 1. Punto de partida

**Lo que ya funciona:**

- Los grupos nuevos se crean y los que cambian se actualizan, todo en bloque (`bulk_create` / `bulk_update`).
- Un grupo que ya no devuelve Playflows no se borra: se intenta marcar con `deleted=True`.
- Un grupo que vuelve a aparecer en Playflows se recupera solo con `was_deleted`.
- Las relaciones padre → hijo se reconstruyen en cada ejecución, solo entre grupos activos.
- `--tag-name` ya no crea tags que no existen (`.filter().first()` en lugar de `get_or_create`).
- Sin `--tag-name`, solo se procesan los tags con `deleted=False`.

**Lo que falla o falta:**

| # | Problema | Consecuencia |
|---|---|---|
| 1 | La línea 105 desempaqueta el resultado de `.update()` | Error en cuanto un tag tiene un grupo obsoleto y la ejecución acaba en `failed` |
| 2 | Un tag marcado como borrado deja sus grupos activos | Sus grupos siguen con `deleted=False` para siempre |
| 3 | `--tag-name` sincroniza tags borrados | Recupera los grupos de un tag que ya no debería existir |
| 4 | Un tag vacío en Playflows (`{}`) conserva sus grupos | Siguen activos grupos que ya no existen |
| 5 | Las pantallas que leen los grupos | Si no filtran por `deleted=False`, enseñan los grupos borrados |

---

## 2. Cambio 1: arreglar la línea 105

### Antes

```python
            stale_removed, _ = PlayflowsTagGroup.objects.filter(
                id__in=stale_ids,
                deleted=False
            ).update(deleted=True)
```

### Después

```python
            # Soft delete: groups no longer returned by Playflows are kept with deleted=True
            stale_removed = PlayflowsTagGroup.objects.filter(
                id__in=stale_ids,
                deleted=False,
            ).update(deleted=True)
```

### Por qué

Cuando los grupos se borraban de verdad se usaba `.delete()`, que devuelve **dos valores**: `(número_borrado, detalle_por_modelo)`. De ahí venía el `stale_removed, _ =`.

Al pasar a borrado lógico se cambió a `.update()`, que devuelve **un solo número**: las filas actualizadas. Python intenta repartir ese número en dos variables y falla con:

```
cannot unpack non-iterable int object
```

| Método | Devuelve | Ejemplo |
|---|---|---|
| `.delete()` | dos valores | `(3, {'rss.PlayflowsTagGroup': 3})` |
| `.update(...)` | un número | `3` |

El error salta **en cuanto un tag tiene algún grupo que Playflows ya no devuelve**. Como `process_tag` lo convierte en un mensaje `error`, toda la ejecución termina en `failed`.

El `deleted=False` del filtro hace que los grupos que ya estaban borrados no se vuelvan a contar.

---

## 3. Cambio 2: marcar como borrados los grupos de un tag borrado

### Qué añade

Un método nuevo en la clase `Command`, por ejemplo debajo de `finish_task`:

```python
    def soft_delete_groups_of_deleted_tags(self, region, tag_name=None):
        """Mark as deleted the groups of tags already flagged as deleted in the region."""
        groups = PlayflowsTagGroup.objects.filter(
            tag__region=region, tag__deleted=True, deleted=False,
        )
        if tag_name:
            groups = groups.filter(tag__tag_name=tag_name)
        return groups.update(deleted=True)
```

Y la llamada en `handle`, justo después de `if not sid: raise ...`:

```python
            n_soft_deleted = self.soft_delete_groups_of_deleted_tags(region, tag_name)
            if n_soft_deleted:
                logger.info(f'{n_soft_deleted} groups of deleted tags marked as deleted')
                messages.append({
                    'level': 'info', 'tag': tag_name,
                    'detail': f'{n_soft_deleted} groups of deleted tags marked as deleted',
                })
```

### Por qué

Cuando el sync de tags marca un `PlayflowsTag` con `deleted=True`, este comando lo excluye (`filter(region=region, deleted=False)`). Nadie vuelve a tocar sus grupos y **se quedan con `deleted=False` para siempre**.

El FK `tag` tiene `on_delete=models.CASCADE`, pero eso **solo actúa cuando la fila del tag se borra de verdad** (`DELETE`). Cambiar `deleted=True` es un `UPDATE` normal y Django no lo propaga a los grupos. Hay que hacerlo a mano.

### Ejemplo

| Antes de ejecutar | Después de ejecutar |
|---|---|
| `TAG_X`: `deleted=True` | `TAG_X`: `deleted=True` |
| `PARENT` (de `TAG_X`): `deleted=False` | `PARENT`: `deleted=True` |
| `CHILD` (de `TAG_X`): `deleted=False` | `CHILD`: `deleted=True` |

Mensaje en `task_date`: `"2 groups of deleted tags marked as deleted"`.

### Detalles

- **Es un solo `UPDATE`** a la base de datos, haya 10 grupos o 10.000.
- **Se puede ejecutar varias veces:** gracias al `deleted=False` del filtro, la segunda vez no encuentra grupos pendientes y no cambia nada.
- **Con `--tag-name`** solo afecta a ese tag. Sin él, a todos los tags borrados de la región.
- **Va fuera de la transacción de cada tag**, al principio de la ejecución, para que no dependa de que un tag concreto vaya bien o mal.
- **Las relaciones de un tag borrado no se tocan.** El tag ya no se procesa, así que no se ejecuta la reconstrucción de relaciones y su árbol queda guardado tal como estaba. Como los grupos tienen `deleted=True`, basta con filtrar los grupos para que no aparezcan.

### Si el tag vuelve a activarse

Si el sync de tags vuelve a poner `deleted=False`, la siguiente ejecución lo procesa otra vez. Sus grupos se recuperan con `was_deleted` y sus relaciones se reconstruyen. No hay que hacer nada más.

---

## 4. Cambio 3: `--tag-name` no sincroniza un tag borrado

### Antes

```python
            else:
                tag = PlayflowsTag.objects.filter(
                    tag_name=tag_name, region=region,
                ).first()

                if tag is None:
                    logger.warning(f"Tag {tag_name} not found for region {region}")
                    messages.append({
                        'level': 'warning', 'tag': tag_name,
                        'detail': f'Tag not found for region {region}',
                    })
                tags = [tag] if tag else []
```

### Después

```python
            else:
                tag = PlayflowsTag.objects.filter(
                    tag_name=tag_name, region=region,
                ).first()

                if tag is None:
                    logger.warning(f'Tag {tag_name} not found for region {region}')
                    messages.append({
                        'level': 'warning', 'tag': tag_name,
                        'detail': f'Tag not found for region {region}',
                    })
                elif tag.deleted:
                    logger.warning(f'Tag {tag_name} is deleted, skipping sync')
                    messages.append({
                        'level': 'warning', 'tag': tag_name,
                        'detail': 'Tag is deleted, groups marked as deleted',
                    })
                    tag = None
                tags = [tag] if tag else []
```

### Por qué

Sin `--tag-name` se filtra por `deleted=False`, pero **con `--tag-name` no**. Si alguien lanzaba el comando a mano con un tag borrado:

1. El comando lo sincronizaba como si estuviera activo.
2. `was_deleted` recuperaba todos sus grupos (`deleted=False`).
3. Se deshacía justo lo que hace el cambio 2.

Ahora las dos formas de lanzar el comando se comportan igual con los tags borrados. Los grupos de ese tag ya los ha marcado el cambio 2, que se ejecuta antes.

---

## 5. Cambio 4: tag que existe pero se queda vacío en Playflows

### Antes (`process_tag`)

```python
            result = playflows_api.get_groups_with_content(sid, tag.tag_name)
            if not result:
                logger.warning(f'No groups found for tag {tag.tag_name}')
                return {'level': 'warning', 'tag': tag.tag_name, 'detail': 'No groups found'}
```

### Después

```python
            result = playflows_api.get_groups_with_content(sid, tag.tag_name)

            # None means Playflows failed or returned no data: never delete on a failure
            if result is None:
                logger.warning(f'No data returned by Playflows for tag {tag.tag_name}')
                return {'level': 'warning', 'tag': tag.tag_name, 'detail': 'No data returned'}

            # {} means Playflows answered and the tag has no groups: mark existing groups as deleted
            if not result:
                _, n_stale = self.sync_tag_groups(tag, {})
                logger.warning(
                    f'No groups found for tag {tag.tag_name}, {n_stale} groups marked as deleted'
                )
                return {
                    'level': 'warning', 'tag': tag.tag_name,
                    'detail': f'No groups found, {n_stale} groups marked as deleted',
                }
```

### Por qué

`get_groups_with_content` puede devolver dos cosas "vacías" que **no significan lo mismo**:

| Devuelve | Significa | Qué hay que hacer |
|---|---|---|
| `None` | Playflows ha fallado (`status != success`) o no ha mandado `data` | **Nada.** Es un fallo, no un borrado |
| `{}` | Playflows ha respondido bien y el tag no tiene grupos (por ejemplo `"members-of": null`) | Marcar como borrados los grupos que teníamos |

Antes, `if not result` metía los dos casos en el mismo saco y salía sin tocar nada. Si un tag se vaciaba en Playflows, **sus grupos seguían activos en nuestra BD**.

**Por qué no se borra con `None`:** si un corte o un error puntual de Playflows se tratara como "tag vacío", una sola caída marcaría como borrados todos los grupos de todos los tags.

**Por qué se reutiliza `sync_tag_groups(tag, {})`:** ya hace todo lo necesario y no hace falta código nuevo. Con un resultado vacío:

1. Todos los grupos existentes quedan como obsoletos (`stale_keys` = todos).
2. Se marcan con `deleted=True` (el cambio 1).
3. Se borran las relaciones del tag y no se crea ninguna nueva.
4. Devuelve `(0, número_de_grupos_marcados)`.

Todo va dentro de la misma transacción que una sincronización normal.

**Si Playflows devuelve `{}` por error un día,** no se pierde nada. La siguiente ejecución que reciba los grupos los recupera con `was_deleted` y reconstruye las relaciones. Esa es la ventaja del borrado lógico.

**Efecto sobre los tags obsoletos del bug de noviembre** (`*_OLD`, `*DONOTUSE`, `HK_/IN_MARKETDATA_*`, que devuelven `"members-of": null`): sus grupos pasarán a `deleted=True`. Es lo correcto, porque esos grupos ya no existen en Playflows.

---

## 6. Resumen: qué pasa en cada caso

| Situación | Grupos | Relaciones | Estado de la ejecución |
|---|---|---|---|
| Un grupo desaparece de Playflows | Ese grupo: `deleted=True` | Se quitan las suyas | `success` |
| Un grupo vuelve a aparecer | `deleted=False` (`was_deleted`) | Se reconstruyen | `success` |
| El sync de tags marca el tag como borrado | Todos los del tag: `deleted=True` | Se conservan intactas | `success` |
| `--tag-name` con un tag borrado | Todos los del tag: `deleted=True`; no se sincroniza | Se conservan intactas | `success` (`warning`) |
| El tag vuelve a activarse | Se recuperan los que siguen en Playflows | Se reconstruyen | `success` |
| Playflows devuelve el tag sin grupos (`{}`) | Todos los del tag: `deleted=True` | Se quitan | `success` (`warning`) |
| Playflows falla (`None`) | No se tocan | No se tocan | `success` (`warning`) |
| Error al procesar un tag | No se tocan (la transacción se deshace) | No se tocan | `failed` |

---

## 7. Fuera del comando: qué hay que revisar

### 7.1 Las pantallas tienen que filtrar por `deleted=False`

**Esto es imprescindible.** Con borrado lógico, los grupos borrados siguen en la tabla. Si quien los lee no filtra, los seguirá enseñando y todos los cambios anteriores no se notarán.

Revisar al menos:

- `group_lookup_search` (Global Search → Group lookup): la búsqueda del grupo raíz y la carga de sus subgrupos.
- El modal de tags de Playflows (`pf_tag_modal_details.html` y su vista).
- Cualquier otra consulta sobre `PlayflowsTagGroup` o sobre `children`.

Ejemplo:

```python
PlayflowsTagGroup.objects.filter(tag=tag, deleted=False)
group.children.filter(deleted=False)
```

### 7.2 Opcional: marcar los grupos en el mismo momento en que se borra el tag

Con el cambio 2, los grupos se marcan en la **siguiente ejecución** de este comando, no en el momento exacto en que se borra el tag. Si se quiere que sea inmediato, se puede añadir lo mismo en el código que pone `PlayflowsTag.deleted=True` (seguramente `playflows_tag.py`):

```python
PlayflowsTagGroup.objects.filter(tag__in=deleted_tags, deleted=False).update(deleted=True)
```

Aunque se añada ahí, conviene dejar también el cambio 2 en este comando como red de seguridad. No cuesta nada: si no queda ningún grupo pendiente, el `UPDATE` no cambia ninguna fila.

### 7.3 Opcional: proteger contra el borrado de verdad de un tag

Si alguien hace `tag.delete()` o borra la fila del tag en BD, el `on_delete=models.CASCADE` elimina **de verdad** todos sus grupos y relaciones, y se pierde el historial.

Si los tags solo deberían borrarse de forma lógica, se puede cambiar a:

```python
tag = models.ForeignKey('PlayflowsTag', on_delete=models.PROTECT, null=True, blank=True,
                        related_name='groups')
```

Con `PROTECT`, ese borrado da error en lugar de llevarse los grupos por delante. Necesita una migración, pero solo cambia la restricción, no los datos.

### 7.4 Relaciones con `deleted`

Las relaciones (`children`) usan la tabla intermedia que crea Django por defecto, que **no tiene columna `deleted`**. Por eso no se pueden marcar: o se conservan o se borran.

Con los cambios de este documento no hace falta, porque basta con filtrar los grupos. Solo merecería la pena un modelo intermedio propio (`through=`) con su campo `deleted` si se necesitara saber qué relación concreta desapareció y cuándo. Eso implica una migración con `SeparateDatabaseAndState` y reescribir la reconstrucción de relaciones.

---

## 8. Tests (`rss/tests.py`)

```python
from unittest import mock

from django.core.management import call_command
from django.test import TestCase

from rss.models import PlayflowsTag, PlayflowsTagGroup, TaskUpdateDate

COMMAND_MODULE = 'rss.management.commands.playflows_groups_update'


@mock.patch(f'{COMMAND_MODULE}.PlayflowsAPI')
class PlayflowsGroupsUpdateSoftDeleteTest(TestCase):

    def setUp(self):
        self.tag = PlayflowsTag.objects.create(tag_name='TAG_X', region='emea', deleted=False)
        self.parent = PlayflowsTagGroup.objects.create(
            tag=self.tag, name='PARENT', type='ip', content=[], resolved_content=['10.0.0.1'],
        )
        self.child = PlayflowsTagGroup.objects.create(
            tag=self.tag, name='CHILD', type='ip', content=['10.0.0.1'], resolved_content=['10.0.0.1'],
        )
        self.parent.children.add(self.child)

    def last_task(self):
        return TaskUpdateDate.objects.filter(name='playflows_groups_update').latest('id')

    def mark_tag_deleted(self):
        self.tag.deleted = True
        self.tag.save(update_fields=['deleted'])

    # Change 1
    def test_stale_group_is_soft_deleted(self, playflows_api_mock):
        api = playflows_api_mock.return_value
        api.get_sid.return_value = 'sid'
        api.get_groups_with_content.return_value = {
            'PARENT': {'type': 'ip', 'ips': ['10.0.0.2'], 'services': [], 'subgroups': []},
        }

        call_command('playflows_groups_update', '--tag-name', 'TAG_X', '--region', 'emea')

        self.child.refresh_from_db()
        self.assertTrue(self.child.deleted)
        self.assertEqual(self.last_task().status, 'success')

    # Change 1: a group that comes back is restored
    def test_soft_deleted_group_is_restored(self, playflows_api_mock):
        self.child.deleted = True
        self.child.save(update_fields=['deleted'])
        api = playflows_api_mock.return_value
        api.get_sid.return_value = 'sid'
        api.get_groups_with_content.return_value = {
            'PARENT': {'type': 'ip', 'ips': [], 'services': [], 'subgroups': ['CHILD']},
            'CHILD': {'type': 'ip', 'ips': ['10.0.0.1'], 'services': [], 'subgroups': []},
        }

        call_command('playflows_groups_update', '--tag-name', 'TAG_X', '--region', 'emea')

        self.child.refresh_from_db()
        self.assertFalse(self.child.deleted)
        self.assertTrue(self.parent.children.filter(id=self.child.id).exists())

    # Change 2
    def test_deleted_tag_soft_deletes_groups_and_keeps_edges(self, playflows_api_mock):
        playflows_api_mock.return_value.get_sid.return_value = 'sid'
        self.mark_tag_deleted()

        call_command('playflows_groups_update', '--region', 'emea')

        self.assertFalse(PlayflowsTagGroup.objects.filter(tag=self.tag, deleted=False).exists())
        self.assertTrue(self.parent.children.filter(id=self.child.id).exists())
        playflows_api_mock.return_value.get_groups_with_content.assert_not_called()
        self.assertEqual(self.last_task().status, 'success')

    # Change 3
    def test_deleted_tag_by_name_is_not_synced(self, playflows_api_mock):
        playflows_api_mock.return_value.get_sid.return_value = 'sid'
        self.mark_tag_deleted()

        call_command('playflows_groups_update', '--tag-name', 'TAG_X', '--region', 'emea')

        self.assertFalse(PlayflowsTagGroup.objects.filter(tag=self.tag, deleted=False).exists())
        playflows_api_mock.return_value.get_groups_with_content.assert_not_called()
        self.assertEqual(
            self.last_task().message[-1]['detail'], 'Tag is deleted, groups marked as deleted',
        )

    # Change 4: empty tag
    def test_empty_tag_soft_deletes_groups(self, playflows_api_mock):
        api = playflows_api_mock.return_value
        api.get_sid.return_value = 'sid'
        api.get_groups_with_content.return_value = {}

        call_command('playflows_groups_update', '--tag-name', 'TAG_X', '--region', 'emea')

        self.assertFalse(PlayflowsTagGroup.objects.filter(tag=self.tag, deleted=False).exists())
        self.assertFalse(self.parent.children.exists())
        self.assertEqual(
            self.last_task().message[-1]['detail'], 'No groups found, 2 groups marked as deleted',
        )
        self.assertEqual(self.last_task().status, 'success')

    # Change 4: a Playflows failure never deletes anything
    def test_api_failure_keeps_groups(self, playflows_api_mock):
        api = playflows_api_mock.return_value
        api.get_sid.return_value = 'sid'
        api.get_groups_with_content.return_value = None

        call_command('playflows_groups_update', '--tag-name', 'TAG_X', '--region', 'emea')

        self.assertEqual(PlayflowsTagGroup.objects.filter(tag=self.tag, deleted=False).count(), 2)
        self.assertTrue(self.parent.children.filter(id=self.child.id).exists())
        self.assertEqual(self.last_task().message[-1]['detail'], 'No data returned')
```

| Test | Comprueba |
|---|---|
| `test_stale_group_is_soft_deleted` | Cambio 1. Sin el arreglo, la ejecución acaba en `failed` |
| `test_soft_deleted_group_is_restored` | Un grupo que vuelve a aparecer se recupera con su relación |
| `test_deleted_tag_soft_deletes_groups_and_keeps_edges` | Cambio 2, procesando todos los tags |
| `test_deleted_tag_by_name_is_not_synced` | Cambio 3 |
| `test_empty_tag_soft_deletes_groups` | Cambio 4 con `{}` |
| `test_api_failure_keeps_groups` | Cambio 4 con `None`: un fallo no borra nada |

Para ejecutarlos:

```bash
python manage.py test rss
```

Si `PlayflowsTag` tiene más campos obligatorios, hay que añadirlos en `setUp`.

---

## 9. Pasos para cerrarlo

1. Aplicar los cambios 1 a 4 en el comando.
2. Revisar que las pantallas filtran por `deleted=False` (apartado 7.1).
3. `python manage.py test rss`: todos los tests en verde.
4. En **STG** (nunca contra PROD):
   - Lanzar el comando sin `--tag-name` para `emea`, `amer` y `apac`.
   - Comprobar que no hay errores en la última ejecución:
     ```sql
     SELECT m->>'tag' AS tag, m->>'detail' AS detail
     FROM task_date, jsonb_array_elements(message::jsonb) AS m
     WHERE id = (SELECT max(id) FROM task_date WHERE name = 'playflows_groups_update')
       AND m->>'level' = 'error';
     ```
   - Comprobar que ningún tag borrado conserva grupos activos (debe salir vacío):
     ```sql
     SELECT t.tag_name, COUNT(*) AS active_groups
     FROM pf_tag_group g
     JOIN pf_tag t ON t.id = g.tag_id
     WHERE t.deleted = TRUE AND g.deleted = FALSE
     GROUP BY t.tag_name;
     ```
     *(Ajusta `pf_tag` al `db_table` real de `PlayflowsTag`.)*
   - Lanzar el comando dos veces seguidas: la segunda no debería marcar ni recuperar nada.
5. Decidir si se añaden los opcionales del apartado 7.2 (marcar al borrar el tag) y 7.3 (`PROTECT`).
