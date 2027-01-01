---
name: timeline-check
description: Checks an Excel timeline and its findings against the raw events. Use when the investigator asks to QC, verify, review or double-check a timeline or findings.
---
# Check a timeline against the raw events

The raw event is the truth. Your notes, findings and earlier answers are what is being checked.

1. `rir-timeline check output/timeline.xlsx`. It reads every record again and compares times, data types, raw text and
   named values. It can't judge meaning; that is your part.
2. Go through every row, not a sample. Read the raw event, then the description. Ask of each:
   - Does this event say it, or did I add who, why, how or success?
   - Is the account, direction (from, to), computer and time the event's own?
   - Is confirmed right? If any part is worked out, it is suspected.
   - Is there an innocent explanation I haven't ruled out?
3. Then check each finding the rows name: does every claim have a raw event, and does any raw event contradict it?
   Look for records around the key events that the timeline leaves out.
4. Correct `output/timeline.json`, build it again and run the check again. Revise findings that were wrong.
5. Report a table: row, what was wrong, what the raw event says, what you changed. Count the rows checked and rows
   changed. If nothing was wrong, say what you compared. List what the raw events can't settle.
