# Playbooks

One per kind of activity. Read a playbook when you have a sign of that activity, not before: it narrows what you look at.
Each says what to answer, what to run, what innocent things look the same, what the evidence can't show, and when to stop and ask.

| You have | Read |
|---|---|
| A strange download, attachment, script or link | [first-entry.md](first-entry.md) |
| An unknown program, or a file in an odd place | [unknown-program.md](unknown-program.md) |
| PowerShell that is hidden, encoded or downloads something | [powershell.md](powershell.md) |
| A new service, task, Run key or WMI subscription | [persistence.md](persistence.md) |
| LSASS, SAM, NTDS or odd Kerberos activity | [credential-theft.md](credential-theft.md) |
| An odd logon, or an account on a host it doesn't use | [logons-and-movement.md](logons-and-movement.md) |
| A connection to an unknown address, or regular traffic | [connections.md](connections.md) |
| Archives, uploads, USB drives, large copies | [data-theft.md](data-theft.md) |
| A cleared log, a gap in time, or file times that don't fit | [hidden-tracks.md](hidden-tracks.md) |
| Encrypted files, ransom notes, deleted backups | [ransomware.md](ransomware.md) |
| A cloud key, account or token used from somewhere new | [cloud-stolen-access.md](cloud-stolen-access.md) |
| New cloud roles, policies or app permissions | [cloud-privileges.md](cloud-privileges.md) |
| New cloud users, keys, app secrets or functions | [cloud-staying-in.md](cloud-staying-in.md) |
| Buckets, storage or snapshots read or shared | [cloud-data-theft.md](cloud-data-theft.md) |
| AI models or large servers nobody ordered | [cloud-ai-and-servers.md](cloud-ai-and-servers.md) |
| Cloud logging stopped, narrowed or deleted | [cloud-log-tampering.md](cloud-log-tampering.md) |

Web servers: [../web-logs.md](../web-logs.md). Cloud: [../cloud-logs.md](../cloud-logs.md). Mail compromise in Microsoft 365 isn't covered here.

The lines in `text` blocks are tool calls: the tool's name, then its arguments. Replace IMAGE, USER, FILE, ADDRESS, START and END.
They are where to begin, not the whole job. Write your own `run_query` as soon as you have something exact to look for.

**For every playbook**

- `not_collected` and an empty result are different. Say which one you got.
- Look for what would prove you wrong before you look for more of the same.
- Follow the activity to the other hosts, and apply the clock differences in case_status.
- Record each finding when you have it. Do the next step before you call anything high confidence.
