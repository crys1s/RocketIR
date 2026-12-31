# Stolen cloud access

ATT&CK: T1078.004, T1528, T1552

## Answer
1. Which key, token or account was misused, and from when?
2. How was it taken: phished, left in code, read from a server?
3. What else did it lead to?

## Run
```text
cloud_activity {"view": "timeline", "identity": "KEY", "limit": 50}
cloud_activity {"view": "first_seen", "identity": "USER", "start": "START"}
follow_access {"identity": "KEY"}
cloud_activity {"view": "refused", "ip": "ADDRESS"}
```
Start with the key, not the name: a name can have several keys, and the owner may still be using one.
Then look at `others_from_the_same_addresses`. That is how you find the second stolen key.

## Looks the same but is innocent
- People travel, use VPNs and change laptops. A new address with the usual program and usual work is weak.
- A deployment role comes from many addresses. Compare with the days before.
- Console work shows AWS services as the caller, in `cloud_via`.

## Can't show
- How the key was taken. That is usually on a laptop, in a code repository or on a web server, so look there.
- A key made before the logs begin.
- Who was at the keyboard.

## Stop and ask
As soon as a second person's key or account looks stolen. That widens the case.

## Done when
You have the first misuse, every key and role it led to, and every address used.
