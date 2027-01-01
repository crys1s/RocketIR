---
name: timeline
description: Makes the case's Excel timeline, with the raw event behind every row. Use when the investigator asks for a timeline, a chronology or an Excel or spreadsheet of events.
---
# Excel timeline

Output: `output/timeline.xlsx`, one event per row, in time order. Columns: Timestamp (UTC), Data type, Finding or
event description, Confirmed or suspected, Raw event log, Finding ID. Run `rir-timeline` alone for the row format.

1. Collect the events: every finding's timeline entries, then key events that belong to no finding yet. Keep what
   explains the attack, and what looked like part of it but wasn't shown to be. Leave out routine activity.
2. Open each record and read it. Write `output/timeline.json`, one event per row, describing only what that record
   says. Two facts from two records are two rows.
   - confirmed: the record itself says it. A file's creation record confirms the file appeared, not who made it.
   - suspected: you worked it out, or the record shows something close. Say how in `why`.
   - Nothing found is not an event. Put gaps, such as a cleared log, in chat.
3. Link each row to its finding. If findings can't be saved, use P-1, P-2 and name them in `findings`.
4. `rir-timeline build output/timeline.json`. It fills in the time, data type and raw event, and refuses rows their
   record doesn't support. Fix the row; don't reword it only to get past the check.
5. `rir-timeline check output/timeline.xlsx`, then follow the timeline-check skill if they want it reviewed.
6. Tell the investigator where the file is, how many rows are confirmed and suspected, which period and computers it
   covers, and what is missing.

If nothing malicious was found, say so. Don't fill a timeline to have one.
