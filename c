# EMEAPLAYFLOWS-3898

**What's the input?**
Users from the emea_netsec and apac_netsec teams who try to change AVI WAF rules.

**What's the output?**
Both teams can change AVI WAF rules again.

**What's the logic applied?**
- **Root cause:** the AVI WAF code was moved from the rss app to the hosting app, but no permission was created for the new hosting tables. The existing check was looking for a permission that no longer matched, so it failed.
- **Fix:** a new permission was created and linked to the hosting AVI WAF model:
  - Codename: `change_waf_rules`
  - Name: Can change aviwaf rules
  - Content type: hosting | avi iwaf
- The permission is granted to emea_netsec and apac_netsec through the `ldap_use.py` command.

**How to test?**
Log in with a user from emea_netsec and another from apac_netsec, go to WAF → AVI WAF and change a rule. Both can save the change. A user from any other team gets no access.

**DB changes / commands**
- New row in `auth_permission` (`change_waf_rules`, content type hosting | avi iwaf).
- No new scheduled task. `ldap_use.py` keeps its current schedule and assigns the permission to both teams.
