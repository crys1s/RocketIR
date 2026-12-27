# Staying in the cloud

ATT&CK: T1098, T1136.003, T1546

## Answer
1. What did they leave behind that still works?
2. Which of it is still there?

## Run
```text
cloud_activity {"view": "changes", "start": "START", "ip": "ADDRESS"}
follow_access {"identity": "KEY"}
run_query {"why": "code that runs by itself", "query": {"bool": {"minimum_should_match": 1, "should": [{"wildcard": {"action": "*function*"}}, {"wildcard": {"action": "*eventsource*"}}, {"wildcard": {"action": "*rule*"}}]}}, "fields": ["user", "action", "cloud_target", "src_ip"]}
```
Go through every row with `undone: not seen`. New users, keys, app secrets, trust for an outside account, changed functions and
guest accounts all keep working after a password change. Resetting a password doesn't end tokens already handed out.

## Looks the same but is innocent
- New starters and new apps look the same. Check names against the client's own list.
- Deployment tools replace functions often.

## Can't show
- Whether something is still there now. `not seen` means no record of it being removed. The client has to look.
- Anything made in a region, account or tenant you have no logs for.

## Stop and ask
Before you say they are locked out. That is a contained conclusion, and it needs the client to check each item.

## Done when
There is a list of everything left behind, each marked removed or still to check.
