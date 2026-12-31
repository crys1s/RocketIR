# Cloud log tampering

ATT&CK: T1685.002, T1070

## Answer
1. Was logging stopped, narrowed or deleted, and by whom?
2. Which hours can't be trusted?

## Run
```text
cloud_activity {"view": "changes", "limit": 50}
run_query {"why": "logging changed", "query": {"bool": {"minimum_should_match": 1, "should": [{"wildcard": {"action": "*logging"}}, {"wildcard": {"action": "*trail"}}, {"wildcard": {"action": "*eventselectors"}}, {"wildcard": {"action": "*sink"}}, {"wildcard": {"action": "*diagnosticsettings*"}}, {"wildcard": {"action": "*flowlogs"}}, {"wildcard": {"action": "*bucketlifecycle"}}]}}, "fields": ["user", "action", "cloud_target", "src_ip", "error_code"]}
```
Look for quiet ways too: a short expiry on the log bucket, fewer event types, a region switched off. Then read what case_status
says about missing or changed files, and find the matching gap in time.

## Looks the same but is innocent
- Teams change logging to cut costs, or move it to a new tool. Look for a ticket and a replacement.
- Deployment tools remove and recreate log settings.

## Can't show
- What happened while logging was off. AWS and Azure keep 90 days of changes, and Google Cloud 400, that the client can't switch off. Ask for those.
- Whether files were removed, unless AWS digest files were shared too.

## Stop and ask
When any gap overlaps the attack. The investigator needs it before they rely on anything being absent.

## Done when
Every gap has a start, an end, a cause, and what could fill it.
