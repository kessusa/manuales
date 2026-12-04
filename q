# EMEAPLAYFLOWS-3953 — playflows_groups_update fail error

**What's the input?**
The Playflows groups of each tag, read by `playflows_groups_update --region <region>` (or `--tag-name <tag> --region <region>`).

**What's the output?**
- The command no longer fails: every run ends in `success` unless a tag really raises an error.
- Groups are never physically deleted. A group that disappears from Playflows, or whose tag is deleted, is kept in `pf_tag_group` with `deleted=True`.
- Each group has an `updated_at` date showing when it was created, changed or marked as deleted.
- Group lookup and the Playflows tag modal only show active groups.

**What's the logic applied?**
- **Root cause:** for obsolete tags (`*_OLD`, `*DONOTUSE`, `HK_/IN_MARKETDATA_*`) Playflows returns `"members-of": null`. `.get(key, {})` only covers a missing key, not a `null` value, so the command crashed with `'NoneType' object has no attribute 'items'`. Now `.get(key) or {}` is used, and these tags are logged as a warning ("No groups found").
- **Groups removed from Playflows:** marked as `deleted=True`. If they come back, they are restored automatically.
- **Tag with no groups (`{}`):** its groups are marked as deleted. **Playflows failure (`None`):** nothing is changed.
- **Deleted tags:** all their groups are marked as deleted at the start of each run. `--tag-name` skips deleted tags.
- **`--tag-name` with a tag that does not exist:** logged as a warning. The tag is no longer created.
- **`updated_at`:** set on create, change, restore and soft delete. A group that did not change keeps its date.
- **Screens:** `get_group_lookup_root`, `load_group_children_map` and `PlayflowsTagDetailView` filter `deleted=False`.

**How to test?**
1. `python manage.py test rss bookmark` → all tests pass.
2. `python manage.py playflows_groups_update --region emea` and `--region apac` → both runs end in `success` in Job Tasks.
3. `--tag-name HK_MARKETDATA_APAC_HK_UAT_DMZE_SHRU1 --region apac` → "No groups found", `success` (this tag reproduced the original error).
4. `--tag-name NOT_EXISTS --region apac` → "Tag not found", `success`, no tag created.
5. Run the same region twice: the second run only updates the groups that really changed in Playflows (`updated_at`).
6. Group lookup: an active group shows its full tree, a deleted group shows "not found". Tag modal: only active groups are listed.

**DB changes / commands**
- Migration `rss/0002_playflowstaggroups_updated_at`: new column `updated_at` in `pf_tag_group` (`PlayflowsTagGroup` now uses `UpdateDateMixinAbstract`, like `PlayflowsRule`). Run `python manage.py migrate rss`.
- No new scheduled task. `playflows_groups_update` keeps its current schedule.

**Notes**
- `playflows_groups_data.py` still imports `PlayflowsTagGroupLink`, which no longer exists. To be checked in a separate ticket.
- The Message column in Job Tasks shows `-` for this task because it stores a list of messages per tag. To be improved separately if needed.
