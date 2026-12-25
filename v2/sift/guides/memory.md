# Memory captures

Volatility 3 results are loaded as source `memory`, with the image label `memory/<file name>`. case_status shows which
plugins ran. Query them with run_query: data_type is `memory:pslist`, `memory:netscan` and so on, `pid` and `ppid` are
shared fields, and every original column is under `attrs.`.

| Question | Look at |
|---|---|
| What was running? | memory:pslist, memory:pstree, memory:cmdline |
| Is something hiding? | memory:psscan without a match in pslist, and memory:psxview |
| Who was it talking to? | memory:netscan: src is this machine, dst is the other side |
| Injected code? | memory:malfind, memory:ldrmodules with InLoad, InInit and InMem all False |
| Persistence? | memory:svcscan, memory:scheduled_tasks |

- A process in psscan but not pslist is often one that had already ended. Check ExitTime before calling it hidden.
- malfind has many false alarms, especially in browsers, .NET programs and security tools. Look for an MZ header or real
  code in Hexdump and Disasm, then for a network connection or an odd parent.
- PIDs are reused. Match on PID and start time together.
- Memory shows one moment. capture_time in case_status says when. Not being there then doesn't mean it never was.
- A plugin under failed_plugins wasn't checked. Say so.
- Confirm on disk: file_activity, programs_run and process_executions for the same program and time.
