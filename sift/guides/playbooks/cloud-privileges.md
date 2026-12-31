# More privileges in the cloud

ATT&CK: T1098, T1548.005

## Answer
1. What could the account do before, and what after?
2. Which change gave the extra rights, and who made it?
3. Were the new rights used?

## Run
```text
cloud_activity {"view": "changes", "identity": "USER", "start": "START"}
cloud_activity {"view": "refused", "identity": "USER"}
follow_access {"identity": "USER"}
run_query {"why": "changes to who may do what", "query": {"bool": {"minimum_should_match": 1, "should": [{"wildcard": {"action": "*policy*"}}, {"wildcard": {"action": "*role*"}}, {"wildcard": {"action": "*consent*"}}]}}, "fields": ["user", "action", "cloud_target", "error_code", "src_ip"]}
```
Read the change itself with `get_record`: the policy or role is in the full record. Many refusals, then success, is the usual shape.

## Looks the same but is innocent
- Deployment tools change policies all day. Look for one made by hand, by someone new, or outside a release.
- Admins grant themselves rights to fix things. Ask.

## Can't show
- What a policy really allows. Conditions, limits and older policies all matter, and they aren't in the log.
- Rights gained through a server's own role, unless you also have that server.

## Stop and ask
Before you say an account had full control. Ask for the policies as they were that day.

## Done when
You can name the change, who made it, and the first use of the new rights.
