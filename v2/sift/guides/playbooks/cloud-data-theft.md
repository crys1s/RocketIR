# Data theft from the cloud

ATT&CK: T1530, T1537, T1552.001

## Answer
1. Which data could they reach, and which did they read?
2. Did it leave: by download, a shared snapshot, a copy to another account, a public link?

## Run
```text
cloud_activity {"view": "changes", "start": "START", "identity": "KEY"}
run_query {"why": "file reads, if they were logged", "query": {"bool": {"minimum_should_match": 1, "should": [{"terms": {"action": ["GetObject", "CopyObject", "GetBlob", "storage.objects.get"]}}, {"term": {"cloud_event_type": "StorageRead"}}]}}, "fields": ["user", "src_ip", "action", "cloud_target"]}
cloud_activity {"view": "data_reads", "start": "START"}
cloud_activity {"view": "timeline", "ip": "ADDRESS", "limit": 50}
```
Look first at `new_address`, and at `server_credentials_used_elsewhere`.
Check case_status too: it says whether file reads were recorded. If they weren't, use bills, network flow logs or the
provider's storage metrics for the volume, and say what you used.

## Looks the same but is innocent
- Backups copy and share snapshots every night, usually with one known account.
- Analysts read whole buckets. Compare with their normal days.

## Can't show
- What was in the files.
- Reads, when read logging was off. Then you can say what they could reach, never what they took.

## Stop and ask
At any sign that personal, health or payment data was reachable. Data theft is a big conclusion either way.

## Done when
You can say what was read, what was only reachable, and what the logs can't tell.
