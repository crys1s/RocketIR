# Persistence

ATT&CK: T1543.003, T1053.005, T1547.001, T1546.003

## Answer
1. What starts automatically that shouldn't, and what does it run?
2. When was it made, and by whom?
3. Did it actually start again later?

## Run
```text
persistence_check {"image": "IMAGE"}
persistence_check {"image": "IMAGE", "place": "services", "limit": 50}
rare_values {"field": "service_group", "max_hosts": 1, "limit": 50}
```
Working from .plaso files only: `rir-plaso persistence HOST`, which checks the same places.
No entries means the place was read. could_not_check means it wasn't: say so, don't call it clean.
Entries are newest first. If the attack may be old, set start and end around it.
Follow the path it runs with [unknown-program.md](unknown-program.md). Look for the process that made it, a second or two before.
Check every host for the same name and the same path.
If the entry loads a stored payload, give its location, size and hash. Don't unpack it.

## Looks the same but is innocent
- Updaters make services and tasks with version numbers in the name.
- OneDrive, Teams and drivers use Run keys. A trusted name proves nothing: check the path.

## Can't show
- A registry key's time is when any value under it last changed. It isn't the time this value was added.
- 4698 (a new task) needs an audit setting. The task's own file and registry entry may still be there.
- 7045 is in the System log, so it can survive a cleared Security log.

## Stop and ask
If it looks like it is still active on a live network. Containment is the investigator's decision.

## Done when
Every automatic start in the time window is explained, or listed as open.
