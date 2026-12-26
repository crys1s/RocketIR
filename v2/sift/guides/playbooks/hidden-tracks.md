# Hidden tracks: cleared logs, gaps, changed times

ATT&CK: T1070.001, T1070.004, T1070.006, T1562

## Answer
1. What was removed or changed, when, and by which account?
2. Which hours can't be seen now?
3. What else covers those hours?

## Run
```text
search_events {"event_ids": [1102, 104]}
run_query {"why": "records per day and log, to see gaps", "query": {"term": {"image": "IMAGE"}}, "aggs": {"log": {"terms": {"field": "channel", "size": 20}, "aggs": {"day": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1d"}}}}}, "limit": 0}
search_events {"command_contains": "wevtutil"}
search_events {"event_ids": [5001, 5007, 4719]}
file_activity {"artifact": "usn_journal", "image": "IMAGE", "start": "START", "end": "END"}
file_activity {"artifact": "mft", "name": "FILE"}
```
For the missing hours use the System log, Sysmon, Prefetch, the file system, the browser, and the logs of the hosts it talked to.
For changed file times, compare attribute_type 16 with 48 for the same file. If 16 is much older than 48, the time may have been set by hand.

## Looks the same but is innocent
- Logs overwrite themselves when full. Then the oldest records are gone and there is no 1102.
- Machines are off at night and at weekends. Compare with other days before calling it a gap.
- Copying, unzipping and installing keep old dates, so 16 is older than 48 for many honest files.
- A clock change moves times. Check the clock notes in case_status first.

## Can't show
- What was in the cleared log. Never guess at it.
- Attribute 48 changes when a file is renamed or moved, so it isn't always the creation time.

## Stop and ask
When you find a log cleared on purpose. It can matter legally, and it changes what the rest of the case can claim.

## Done when
The gap has a start, an end and an account, and every finding in those hours says what it rests on instead.
