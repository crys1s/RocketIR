# AI and server abuse

ATT&CK: T1496, T1578

## Answer
1. Were AI models, GPU servers or mining used at the client's cost?
2. With whose access, and since when?

## Run
```text
cloud_activity {"view": "changes", "start": "START"}
run_query {"why": "AI models called", "query": {"bool": {"minimum_should_match": 1, "should": [{"terms": {"action": ["InvokeModel", "InvokeModelWithResponseStream", "Converse", "ConverseStream"]}}, {"wildcard": {"provider": "*bedrock*"}}, {"wildcard": {"provider": "*aiplatform*"}}]}}, "fields": ["user", "cloud_key", "src_ip", "action", "cloud_target", "cloud_region"]}
run_query {"why": "servers started", "query": {"bool": {"minimum_should_match": 1, "should": [{"wildcard": {"action": "*runinstances*"}}, {"wildcard": {"action": "*instances.insert*"}}, {"wildcard": {"action": "*virtualmachines/write*"}}]}}, "fields": ["user", "src_ip", "cloud_target", "cloud_region", "error_code"]}
automation_signs {"start": "START"}
```
Look at regions the client never uses, and at limits raised just before. Ask for the bill by day and by region: it is often the first sign.

## Looks the same but is innocent
- A new AI project looks just like this. Ask who owns it.
- Automatic scaling starts many servers at once, under a service's name.

## Can't show
- What was asked of the model, unless the client had prompt logging on.
- What ran on a server. That needs the server.

## Stop and ask
If the abuse is still going on. It costs money by the hour, so say so at once.

## Done when
You have who, from when, in which regions, and whether it has stopped.
