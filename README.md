# MISP2Defender

![misp2defender_small.png](misp2defender_small.png)

Push threat intelligence from **MISP** to Microsoft **Defender** for Endpoint. This integration automatically syncs indicators of compromise (IoCs) from your MISP instance to Defender's threat intelligence database, enabling real-time blocking and alerting on malicious indicators.

## Features

- **Automated sync**: Pull indicators from MISP and push them to Defender on a schedule
- **Flexible filtering**: Query specific MISP events by tags, publication status, timestamps, or warning lists
- **Smart expiration**: Set different expiration times per indicator type (IPs expire faster than file hashes)
- **Duplicate detection**: Check existing Defender indicators before pushing to avoid duplicates
- **Custom user agent**: Configurable browser user agent for Microsoft API requests
- **Batch processing**: Push indicators in configurable batch sizes to respect API rate limits
- **AlienVault OTX integration**: Optionally skip indicators already known in OTX
- **VirusTotal check**: Disable `to_ids` on indicators that VirusTotal or Google Safe Browsing consider clean, and override warninglist false positives that VirusTotal considers malicious
- **Dry run mode**: Test configuration without actually pushing to Defender
- **Detailed logging**: Debug mode with parsed indicator output for troubleshooting
- **TLP support**: Shorter expiration for TLP:CLEAR indicators
- **Pagination**: Handle large MISP result sets with configurable page sizes

# Setup

## MISP

You need a working MISP instance and a MISP API key that can read from your server. If you enable the [VirusTotal check](#virustotal-check), the key also needs to be able to edit attributes and add tags, because the check updates `to_ids` and tags in MISP.

## Python virtual environment

Create a virtual environment on your MISP server (or wherever you're running the integration). For example:

```bash
cd /var/www/MISP/misp-custom/misp2defender
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Copy `config.py.default` to `config.py` and fill in your settings.

## Microsoft Defender

### Entra application

You need an Microsoft **Entra application** (previously an Azure App registration), with an **access token** and proper **API permissions**.

1. Sign in to the [Application Registration Portal](https://portal.azure.com/#blade/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/RegisteredApps).
2. Choose **New registration**.
3. Enter an application name, and choose **Register**.
4. Note the **Application ID** (client) and **Directory ID** (tenant)
5. Under Manage, **Certificates & secrets**, choose **New client secret** and add a description. A new secret will be displayed in the **Value** column. Copy this password, it will not be shown again.
6. Assign **API permissions** for the app to access the **WindowsDefenderATP** API. You need at least **Ti.ReadWrite.All**. But in case you want to use the feature to check if indicators already exist in Defender, it's best to allow  **Ti.Read.All** and  **Ti.ReadWrite** as well. Use **Application** permission.

![misp2defender-api-perm.png](misp2defender-api-perm.png)

Also see: [https://learn.microsoft.com/en-us/defender-endpoint/api/apis-intro](https://learn.microsoft.com/en-us/defender-endpoint/api/apis-intro).

### Network flows

The integration requires access to 

- `https://login.microsoftonline.com/`
- `https://api.securitycenter.microsoft.com`
- `https://www.virustotal.com` (only with the VirusTotal check)
- `https://otx.alienvault.com` (only with the OTX check)

# Configuration

## Microsoft Entra authentication

```python
graph_auth = {
  'tenant': '',       # Your Directory ID (tenant)
  'client_id': '',    # Application ID from the app registration
  'client_secret': '', # Client secret value (copy when creating)
}
```

The credentials for your Entra application. All three values are required.

## Microsoft API settings

```python
max_indicators_per_query = 450
quota_requests = 25
targetScope = 'https://api.securitycenter.windows.com/.default'
custom_user_agent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"
```

- `max_indicators_per_query`: Number of indicators to push in a single request. Keep below 500 to avoid API limits.
- `quota_requests`: Maximum API calls per minute before throttling. Adjust based on your rate limits.
- `targetScope`: OAuth scope for Defender API access. Leave as default unless you know what you're doing.
- `custom_user_agent`: Custom browser user agent string for Microsoft requests. Optional, uses default if not set.

## MISP connection

```python
misp_domain = ''          # Full URL to your MISP instance
misp_key = ''             # MISP API key with read access
misp_verifycert = False   # Set to True if using valid SSL certs
```

Basic connection parameters for your MISP instance.

## MISP event filters

```python
misp_event_filters = {
    'published': True,
    'tags': ["workflow:state=\"complete\""],
    'enforceWarninglist': True,
    'publish_timestamp': '2d',
}
misp_event_limit_per_page = 100
```

Controls which MISP events get processed. You can filter by:
- `published`: Only grab published events
- `tags`: Filter by specific MISP tags. If you want to combine multiple tags you can use a filter such as `'tags': {"AND": ["workflow:state=\"complete\"", "curation:target=\"selected-export\""]},`
- `enforceWarninglist`: Skip indicators on MISP warning lists. If you use the [VirusTotal check](#virustotal-check) and want VirusTotal to override warninglist hits, set this to `False` (see below)
- `publish_timestamp`: Time window (e.g., '2d' for last 2 days, '1h' for last hour)
- Other filters: `eventid`, `date_from`, `date_to`, `last`, `limit`, etc.

The `misp_event_limit_per_page` sets pagination size when fetching events.

## Logging and debug

```python
verbose_log = True
log_file = "misp2defender.log"
log_json_file = ""
dry_run = False
write_parsed_eventid = True
write_parsed_indicators = True
```

- `verbose_log`: Enable detailed debug logging
- `log_file`: Where to write logs
- `log_json_file`: Log raw JSON responses from Defender API to this file (leave empty to disable)
- `dry_run`: Test run without actually pushing to Defender
- `write_parsed_eventid`: Log each event ID being processed
- `write_parsed_indicators`: Write parsed indicators to a JSON file for review

## MISP attribute processing

```python
misp_flatten_attributes = True
```

When enabled, extracts attributes from MISP objects and processes them as individual indicators.

## AlienVault OTX check

```python
exclude_if_in_alienvault = False
otx_alienvault_api = ""
```

Skip indicators that already exist in AlienVault OTX, meaning they are referenced in at least one OTX pulse. Requires an OTX API key. Adds one OTX request per indicator but reduces duplicate intel.

## VirusTotal check

```python
vt_api_key = ""
vt_url = "https://www.virustotal.com/api/v3"
vt_vetted_check_only = False
vt_only_after_otx = False
vt_new_indicator_days = 3
vt_new_indicator_threshold = 90
vt_malicious_threshold = 20
vt_requests_per_minute = 4
vt_warninglist_disabled_tag = "curation:curated=\"disable_ids_warninglist\""
vt_warninglist_remove_tags = ["curation:curated=\"disable_ids_warninglist\"", "workflow:todo=\"review-for-false-positive\""]
vt_safe_tag = "curation:curated=\"disable_because_virustotal_safe\""
vt_gsb_clean_tag = "curation:curated=\"google_safe_browsing_clean\""
vt_malicious_tag = "curation:curated=\"keep_ids_because_virustotal_malicious\""
```

Look up each indicator in VirusTotal before it's pushed to Defender. The check is enabled when `vt_api_key` is set. It changes `to_ids` and adds local tags in MISP, so the MISP API key needs write access. In a `dry_run` the lookups still happen and the decisions are logged, but MISP is not changed.

Which attributes are checked:
- `vt_vetted_check_only`: when `True`, only vetted attributes (tagged with one of `vetted_attribute_classifier`) are checked. When `False`, all attributes are checked.
- `vt_only_after_otx`: when `True`, the indicator is first looked up in AlienVault OTX. If it's known in OTX (referenced in at least one pulse), VirusTotal is not queried; if it's not known (or OTX can't be queried), it is. Requires `otx_alienvault_api`. Note that if `exclude_if_in_alienvault` is also `True`, indicators known in OTX are not pushed at all.
- With both set to `True`, only vetted attributes that are not known in OTX are checked.

What happens with the result:
- **Not in VirusTotal**, or VirusTotal can't be reached: nothing changes.
- **New indicator**: if VirusTotal first saw the indicator `vt_new_indicator_days` days ago or less, nothing changes; the engines have had too little time to judge it. For files and URLs this is the first submission date; for domains and hostnames, which have no submission date, it's the domain registration date. IP addresses have neither, so they're always evaluated.
- **Clean**: if at least `vt_new_indicator_threshold` % of the engines report the indicator as clean, `to_ids` is disabled, the attribute is tagged with `vt_safe_tag`, and the indicator is not pushed.
- **Google Safe Browsing clean** (URLs, domains, hostnames): if Google Safe Browsing reports it clean, `to_ids` is disabled, the attribute is tagged with `vt_gsb_clean_tag`, and the indicator is not pushed.
- **Malicious**: if at least `vt_malicious_threshold` % of the engines flag the indicator as malicious, `to_ids` is never disabled, whatever the two rules above say.
- **Warninglist override**: an attribute whose `to_ids` is off and that carries `vt_warninglist_disabled_tag` was disabled by the warninglist. If at least `vt_malicious_threshold` % of the engines flag it as malicious, VirusTotal takes precedence: `to_ids` is re-enabled, the tags in `vt_warninglist_remove_tags` are removed, `vt_malicious_tag` is added, and the indicator is pushed. Otherwise it stays disabled and isn't pushed.

Percentages are calculated over the engines that returned a verdict (malicious, suspicious, harmless, undetected). Engines that timed out or don't support the type are not counted.

> **Set `enforceWarninglist` to `False` to use the warninglist override.**
> The default configuration has `enforceWarninglist: True` in `misp_event_filters`. With that setting, MISP leaves attributes that match a warninglist out of the search results, so the VirusTotal check never sees them and can't override them.
>
> Setting it to `False` doesn't mean warninglist hits get pushed to Defender: their `to_ids` flag is off, so they are still skipped unless VirusTotal re-enables them.
>
> When the VirusTotal check is enabled and `enforceWarninglist` is `True`, misp2defender logs a reminder at the start of each run.

`vt_requests_per_minute` throttles lookups to stay within your API quota (4 per minute for a public key; set it to `0` for no limit). When VirusTotal still reports the quota as exceeded after waiting a minute, or rejects the key, the check is turned off for the rest of the run and indicators are handled as if it was disabled. Indicators already in Defender are not looked up.

## Indicator expiration

```python
days_to_expire_ignore_misp_last_seen = True
days_to_expire = 50
consider_attribute_timestamp = False
days_to_expire_start = "valid_from"  # "valid_from" | "current_date"
days_to_expire_mapping = {
    "IpAddress": 90,
    "FileMd5": 99999,
    "FileSha1": 99999,
    "FileSha256": 99999,
    "Url": 365,
    "DomainName": 300,
}
days_to_expire_tlpclear = 7
```

Controls when indicators expire in Defender:
- `days_to_expire`: Default expiration in days
- `consider_attribute_timestamp`: When `True`, discard indicators whose MISP attribute timestamp is older than `days_to_expire` days (the discarded attribute is logged)
- `days_to_expire_start`: Calculate expiration from indicator creation (`valid_from`) or upload time (`current_date`)
- `days_to_expire_mapping`: Override expiration per indicator type. File hashes typically stay valid longer than IPs.
- `days_to_expire_tlpclear`: Short expiration for TLP:CLEAR indicators
- `days_to_expire_ignore_misp_last_seen`: Ignore MISP's last_seen timestamp when calculating expiration

## Defender indicator settings

```python
defender_application = "MISP"
defender_severity = "Medium"              # Informational, Low, Medium, High
defender_recommended_actions = "Block"
defender_generate_alert = True
defender_action = "Audit"                 # Warn, Block, Audit, Alert, AlertAndBlock, BlockAndRemediate, Allowed
defender_action_mapping = {}
```

Default values applied to all pushed indicators:
- `defender_application`: Source tag in Defender
- `defender_severity`: Alert severity level
- `defender_recommended_actions`: What analysts should do
- `defender_generate_alert`: Trigger alerts on matches
- `defender_action`: Enforcement action when indicator is detected
- `defender_action_mapping`: Override `defender_action` per indicator type. Types that aren't in the mapping use `defender_action`. Leave it empty (or leave it out) to use `defender_action` for everything.

Defender only supports `BlockAndRemediate` for file hashes. To use it for hashes and `Block` for the other types:

```python
defender_action_mapping = {
    "FileMd5": "BlockAndRemediate",
    "FileSha1": "BlockAndRemediate",
    "FileSha256": "BlockAndRemediate",
    "IpAddress": "Block",
    "DomainName": "Block",
    "Url": "Block",
}
```

The keys are the Defender indicator types, matched the same way as in `days_to_expire_mapping`.

## Performance optimization

```python
check_if_already_in_defender = True
```

Fetch existing Defender indicators before pushing. Skips duplicates but adds initial overhead. Turn off if you're pushing to an empty Defender instance.

## Vetted attribute filtering

```python
limit_vetted_attributes_from_specific_events = ["curation:source=\"MISP-TEST\""]
vetted_attribute_classifier = ["course-of-action:active=\"deny\""]
```

Control which attributes are uploaded from specific events:
- `limit_vetted_attributes_from_specific_events`: List of event tags that trigger vetted-only mode. When an event has any of these tags, only attributes with vetted tags will be uploaded.
- `vetted_attribute_classifier`: List of attribute tags that mark an indicator as "vetted". Attributes must have at least one of these tags to be uploaded from events marked for vetting.

**Example workflow**: If you have events tagged with `curation:source="MISP-TEST"`, only attributes tagged with `course-of-action:active="deny"` will be uploaded to Defender. This ensures only reviewed/approved indicators from specific sources reach production.

## Always exclude attributes

```python
exclude_always_from_defender = ["curation:curated=\"exclude_from_defender\""]
```

- `exclude_always_from_defender`: Attributes carrying any of these tags are never exported to Defender, regardless of any other filtering rule (leave empty `[]` to disable).

# Running the Integration

## Manual test run

First, test the integration manually to verify your configuration:

```bash
cd /var/www/MISP/misp-custom/misp2defender
source venv/bin/activate
python misp2defender.py
```

Check the log file for errors and verify indicators appear in Defender.

## Automated scheduling

Set up a cron job to run the sync automatically. Edit the crontab for the web user (typically `www-data`):

```bash
sudo crontab -u www-data -e
```

Add a job that runs every 6 hours:

```cron
0 */6 * * * cd /var/www/MISP/misp-custom/misp2defender && venv/bin/python misp2defender.py >> /var/log/misp2defender-cron.log 2>&1
```

Or run it daily at 2 AM:

```cron
0 2 * * * cd /var/www/MISP/misp-custom/misp2defender && venv/bin/python misp2defender.py >> /var/log/misp2defender-cron.log 2>&1
```

The frequency depends on how often your MISP events update and how quickly you need indicators in Defender.

# Older Python versions

If you're using an older Python version (3.8) then in `RequestObject.py`

1. Import Union

```
from typing import Union
```

2. Change ts_to_iso

```
def ts_to_iso(self, ts: Union[str, int]) -> str:
```

# Attribute processing

What happens with each attribute, step by step. This assumes `vt_vetted_check_only = True`, with your vetted tag in `vetted_attribute_classifier`.

1. **MISP query.** Only events matching `misp_event_filters` are fetched. With `enforceWarninglist: True`, MISP leaves out warninglist hits.
2. **Type.** Only types that Defender accepts are processed. `type_attribute` in `misp_event_filters` can narrow this further.
3. **Always exclude.** A tag from `exclude_always_from_defender`: skipped. Never sent to Defender.
4. **Already in Defender.** Skipped. Needs `check_if_already_in_defender = True`.
5. **Already processed.** The same value was already pushed in this run, from another event: skipped.
6. **to_ids.** `to_ids` on: continue. `to_ids` off: skipped. One exception: a vetted attribute with `vt_warninglist_disabled_tag` continues, so VirusTotal can override the warninglist (step 11).
7. **Attribute age.** Only with `consider_attribute_timestamp = True`. Attribute older than `days_to_expire` days: skipped.
8. **Vetted-only events.** Event tagged with `limit_vetted_attributes_from_specific_events`: attributes without the vetted tag are skipped. In other events, they continue.
9. **OTX.** Only with `exclude_if_in_alienvault = True`. In at least one OTX pulse: skipped. Events tagged with `exclude_alienvault_check` aren't checked.
10. **Expiration.** Expiration date already in the past: skipped.
11. **VirusTotal.** Only for vetted attributes. Not vetted: no check, go to step 12. With `vt_only_after_otx = True`, indicators known in OTX aren't checked either.
    - Not in VirusTotal, or VirusTotal unavailable: no change.
    - First seen `vt_new_indicator_days` days ago or less: no change.
    - Disabled by the warninglist, and at least `vt_malicious_threshold` % of engines say malicious: `to_ids` on, `vt_warninglist_remove_tags` removed, `vt_malicious_tag` added. Otherwise: skipped.
    - At least `vt_malicious_threshold` % of engines say malicious: no change.
    - At least `vt_new_indicator_threshold` % of engines say clean: `to_ids` off, `vt_safe_tag` added, skipped.
    - Google Safe Browsing says clean (URLs, domains, hostnames): `to_ids` off, `vt_gsb_clean_tag` added, skipped.
    - Otherwise: no change.
12. **Push.** Sent to Defender, in batches.

In a `dry_run`, MISP isn't changed and nothing is pushed.
