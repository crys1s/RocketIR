# Issues in plain words

A short version of [issues.md](issues.md), with the same numbers.

## Fixed

| Issue | What was wrong | Now |
|---|---|---|
| RIR-001 | Searching for a file by its full path said "nothing found" even when the file was there | Full paths work |
| RIR-002 | One computer's clock was 18 minutes slow and nobody was told, so events could look out of order | Wrong clocks are measured, or you're told they couldn't be checked |
| RIR-003 | "No results" could mean "nothing happened" or "this computer never recorded it" | It says when a computer has no network log |
| RIR-004 | Findings could be recorded with no briefing. We decided that's fine | Each finding shows which briefing it was based on, or that there was none |
| RIR-005 | The list of unusual services was almost all normal ones | The normal ones are grouped or left out |
| RIR-006 | The same file was listed twice, which wasted the agent's attention | It's listed once |
| RIR-007 | Every computer showed a harmless warning when loaded | The warning is gone |
| RIR-008 | Our made-up test cases left out a record real Windows keeps | They now include it |
| RIR-009 | Our scoring tool marked some correct answers as wrong | It scores them fairly |
| RIR-028 | Agents weren't told when you changed the briefing | They're told right away |
| RIR-029 | You couldn't tell which briefing a finding was based on | It's recorded, and the report says if it changed |
| RIR-031 | The agent could start before you had seen what evidence it had | It shows you the full list and waits for you to say go |
| RIR-032 | Our stand-in test database refused a valid query | It accepts it |
| RIR-024 | Small local models had little room left for evidence | They need twice as much room, and we now build for larger models |
| RIR-033 | The agent could announce a big conclusion without asking you | It stops and waits for your yes |
| RIR-034 | When a tool broke, the agent could quietly work around it | It stops and shows you the exact error |
| RIR-035 | A finding could point to a record nobody had opened | Each record comes with the original and proof of where it was seen |
| RIR-036 | The agent's reasoning was lost in long sessions | It's saved in forensic_reasoning.md |
| RIR-037 | Facts and guesses looked the same | Each claim is marked as recorded, indicated or inferred |
| RIR-038 | Our stand-in test database crashed on a normal time filter | It handles it |
| RIR-040 | You couldn't start from evidence already in OpenSearch | Give the agent the index name, approve it, and it starts from there |
| RIR-046 | Loading two disks at the same time made RocketIR forget one of them | You can load several at once. Loading the same disk twice at once is refused |
| RIR-020 | Nothing tracked or limited what a case cost | Every run shows its tokens and cost, and stops at a limit you set |
| RIR-048 | A finding didn't say which AI model wrote it | The report names the model behind each finding |
| RIR-030 | Nothing checked that every question was answered or every computer looked at | The report can't be written until each one is closed |
| RIR-057 | If you declined a finding, the question it answered still counted as answered | The question opens again and says why |
| RIR-058 | With more than about 2,000 log files, the rest were left off the evidence list and nobody was told | Every file is counted, grouped by folder when there are many |
| RIR-059 | AWS activity logs loaded only without a searchable IP address | A proper AWS reader, which also says what is missing |
| RIR-062 | A small booby-trapped file could use up all memory and stop the loader | Such files are refused |
| RIR-060 | It had no ready-made AWS searches or step-by-step guides | It shows what changed, what was refused, what is new, and where a key came from and led. Six cloud playbooks |
| RIR-061 | It couldn't tell you when an attacker may be using an AI attack tool | It says named tool, automated, or can't tell, and shows why |
| RIR-063 | It couldn't read Azure logs properly | An Azure and Entra reader |
| RIR-064 | It couldn't read Google Cloud logs properly | A Google Cloud reader |
| RIR-066 | Some playbooks used old MITRE ATT&CK numbers | They are up to date |
| RIR-067 | Very old AWS records were skipped | They load |
| RIR-052 | Nothing tested a change automatically | GitHub runs all tests on every push |
| RIR-070 | The AI attack tool check said "automated" for nearly every company | It answers for each actor, and says which are new |
| RIR-071 | It named an attack tool in 2 of 40 harmless cases | Only the tool's own marks count, and it takes two kinds |
| RIR-072 | Many important cloud changes were only counted | Far more are sorted, and the rest are listed by name |
| RIR-073 | It missed a real example of data theft with a stolen server role | It warns when a server's access is used elsewhere, and lists who read files |
| RIR-074 | Cloud logs exported from Splunk, Elastic, Azure and others couldn't be loaded | The common ones load, and a refusal gives the real reason |
| RIR-082 | The setup script told you to run a command that failed with "permission denied" | It shows the command that works |
| RIR-083 | The database had no limit on how much memory it could take | It stops at 8 GB, and you can change that |
| RIR-084 | On machines with other forensic tools, one package from the guide would not install | The guide names the one that does |
| RIR-085 | Records with a very long command line couldn't be loaded | They load. Cases made before the fix need to be made again |
| RIR-086 | Counting by some original log fields gave empty or wrong answers without saying so | It refuses, and says how to get the right count |
| RIR-087 | One odd character in a file name could make a whole case unreadable | It no longer matters which characters evidence contains |
| RIR-088 | One very long search could crash the database for every case | Such searches are refused, and each agent takes turns |
| RIR-089 | If an agent misspelled a filter, it got everything back and wasn't told | It is refused, with the right names |
| RIR-090 | Two agents starting a case at the same moment got in each other's way | Only one request waits for you |
| RIR-091 | A power cut could stop work on a case until someone repaired a file | The damaged entry is marked, and work goes on |
| RIR-092 | A typing mistake in a date stopped the agent until you answered | It is told what is wrong and corrects it |
| RIR-093 | After a database outage you had to release each agent separately | One answer releases them all |
| RIR-094 | Three of the investigator's routes skipped a check that the main one had | All of them check |
| RIR-095 | Failed sign-ins weren't kept | They are logged, without the key |
| RIR-096 | After 13 months every agent would have lost the server, with no simple way to renew it | Setup renews it, and a health check warns you first |
| RIR-097 | The server kept opening new connections to the database under load | It reuses them |
| RIR-113 | The agent couldn't work on copies of evidence, and you couldn't see its files | It has its own work folders, linked in your home folder for you to read, and can share one read-only evidence source |
| RIR-115 | The agent stopped if your terminal closed or the connection dropped | It keeps running. Type `rir` to come back to it |
| RIR-126 | You couldn't keep an output you liked for the next case | The agent can turn it into a skill. You read it before it is installed |
| RIR-125 | There was no timeline showing the original event behind each line | Ask for one and you get an Excel file with the raw event, whether it is confirmed, and its finding |
| RIR-124 | The first answer and the search answers were longer than they needed to be | The first answer is about a sixth as long, and searches no longer repeat themselves. Not yet tried by a real agent |
| RIR-123 | Every agent wrote its own converter for .plaso files | They share one tested tool, `rir-plaso`. Not yet tried by a real agent |
| RIR-122 | The ready-made persistence search showed only the oldest services and no registry tasks | One new check covers 14 places and shows the newest first. Not yet tried by a real agent |
| RIR-121 | Copying a large set of records to a file failed after 60 seconds | It carries on in the background, and the agent collects it when it is ready. Not yet tried by a real agent |
| RIR-120 | Agents saved to case memory only near the end, and the server refused good "nothing found" checks | They can save many entries at once, one script can prove its own search works, and they are reminded every 12 commands. Not yet tried by a real agent |
| RIR-119 | The server's own tests stopped working when the year changed to 2027 | They work in any year. RocketIR itself was fine |
| RIR-118 | Agents were asked to decode and describe malware in more detail than a case needs, which may have led the model's safeguards to stop two runs | They mention it briefly: where it is, its hash and what starts it. Not yet tried by a real agent |
| RIR-117 | The agents had no shared memory, so a stopped run lost its work and an unfinished search could pass as "nothing there" | The server now keeps what happened, where agents looked and what they think, and checks each entry. Not yet tried by a real agent |
| RIR-116 | Agents sometimes said the malware had no second way to restart, when it did | The comparison prompt now lists every place to check, and asks for a timeline of the attack. Not yet confirmed by a run |
| RIR-114 | You couldn't compare two runs of the same investigation | One command shows tokens, cost, time, failures and biggest outputs side by side |
| RIR-112 | There was no way to give an agent a tool it needed | It asks you, and an administrator installs it with one command |
| RIR-023 | The case board got slow with thousands of findings | It stays fast |
| RIR-101 | One very long user name could still stop a whole computer from loading | It loads |
| RIR-102 | The first start showed errors, because Docker looked online for images we build ourselves | It only builds them, and never fetches a stranger's |
| RIR-103 | An agent could open a network port that others could connect to | The firewall blocks it |
| RIR-104 | After a restart the agent saw an empty evidence folder and could report "nothing found" | The evidence comes back by itself, and an agent won't start without it |
| RIR-105 | An agent could back a teammate's finding without looking at the evidence | It has to open the record first |
| RIR-111 | An agent could copy a program out of the evidence and run it | Programs run only from system folders it can't change |
| RIR-106 | One script using too much memory could end the whole agent | Only the script should end. Not yet confirmed on a real VM |

## Still open

**Fix before using real cases**

| Issue | What is wrong |
|---|---|
| RIR-011 | The agent could pretend its work was checked by a second agent |
| RIR-019 | Two AI models solved our made-up cases. A public disk image with a known answer comes next |
| RIR-041 | Both models ignored a simple trap for AI. Cleverer ones haven't been tried |
| RIR-042 | When the agent is paused, its command line still works |

**Cost, speed and clarity**

| Issue | What is wrong |
|---|---|
| RIR-021 | Long sessions may be shortened too late, so the agent could forget details |
| RIR-022 | The checking agent uses the same AI model, so it may make the same mistakes |
| RIR-025 | The case overview is longer than it needs to be |
| RIR-026 | Similar alerts aren't grouped, and long ones are cut short |
| RIR-027 | Searching for a very short file name returns unrelated files |
| RIR-039 | The agent needs 7 to 11 answers a case. We don't know yet if people will keep reading before they say yes |
| RIR-043 | It has no threat intel or list of normal Windows files to compare against |
| RIR-044 | It works with fewer forensic tools than Valhuntir |
| RIR-045 | You can only review findings in a terminal |

**From the architecture audit**

| Issue | What is wrong |
|---|---|
| RIR-047 | Some tools update on their own, so the same disk could give slightly different results later |
| RIR-050 | There is no backup |
| RIR-051 | Our own services don't check they're talking to the real database. The risk is small while they share a private network |
| RIR-053 | An agent could start a second copy of the AI program that isn't counted towards the limit |
| RIR-054 | A finding backed by one solid record can't be approved, even when that record is enough |
| RIR-055 | Agents skip some rules that are only written down, such as logging their reasoning |
| RIR-056 | Our made-up cases are too easy to tell good models from very good ones |
| RIR-065 | The cloud readers have seen real logs from only one lab AWS account, and no real Azure or Google Cloud export |
| RIR-068 | The AI attack tool check has only been tested on cases we made up ourselves |
| RIR-069 | Some cloud checks read only the first 5,000 matching records, and say so |

**What we plan to do first:** keep evidence safe,
protect the agent and approvals, make a numbered release, then prove it on real evidence. The numbers are in [issues.md](issues.md).

**From the audit on 27 December 2026**

| Issue | What is wrong |
|---|---|
| RIR-075 | Nobody is told when evidence changes after loading |
| RIR-076 | A load that is cut off stays half done, and the case can still be closed |
| RIR-077 | Hidden characters planted by an attacker reach the agent unmarked |
| RIR-078 | One answer is longer than it needs to be |
| RIR-079 | Some code is too tangled to change safely, and four of the agent's guards have no direct tests |
| RIR-080 | There are no numbered versions and no safe way to update |
| RIR-081 | When you approve a finding, you aren't shown how solid its proof trail is |

**From the stress test and review on 29 December 2026**

| Issue | What is wrong |
|---|---|
| RIR-098 | Unfinished connections are kept open longer than needed |
| RIR-099 | There is an upper limit on how many agents one server can handle, and it can't be raised by adding a second one |
| RIR-100 | The agent machine's protection passed on plain Ubuntu in a container. Three checks still need a real VM |

**Needed for several agents**

| Issue | What is wrong |
|---|---|
| RIR-107 | A misspelled field name gives "nothing found" instead of an error |
| RIR-108 | An idle agent doesn't notice a teammate's message until a person types something |
| RIR-109 | Very large exports are limited and slow to work with |
| RIR-110 | Rules can't be set for one case |

**Later, when several people or agents use it**

| Issue | What is wrong |
|---|---|
| RIR-010 | Any investigator can approve any finding, even a weak one nobody checked |
| RIR-012 | Someone with full control of the server could change an approval without being noticed |
| RIR-013 | The agent can see its own access key |
| RIR-014 | Every agent can use every tool, for three days at a time |
| RIR-015 | There's no record of who was given access, or when |
| RIR-016 | The system trusts whatever name you type on the server |
| RIR-017 | One database login can read every case |
| RIR-018 | Another machine on the lab network could send false activity logs |
| RIR-049 | Someone with admin access could edit a log, and only comparing it with the other logs would show it |
