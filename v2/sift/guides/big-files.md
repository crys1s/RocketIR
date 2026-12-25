# Big logs and exports

Never bring more than 30 KB (about 10,000 tokens) of a file into the conversation, in one go or in pieces.

1. Run `rir-survey <file>`. It takes seconds and shows the size and the kinds of line.
2. Search ALL of the file in place with a script. There is no size limit, and it often answers the question.
3. Load it when you need to cite its lines, count and group in different ways, or match it with other evidence.

| Loading | What happens |
|---|---|
| Whole files, up to 1 GB in total | They load at once. Don't spend time choosing. |
| A folder of rotated logs | Try the folder or a pattern once, and load them together. |
| Whole files over 1 GB in total | load_log asks your investigator, once for all of them. |
| Only part of a file | Always asks, whatever the size, because evidence is left out. |
| You can't tell what is needed | Load it whole, or ask. Don't guess at a part. |

## Choosing a part
- Scan the WHOLE file before you filter it. A filter chosen from a sample hides what the sample missed.
- Copy `/opt/rir/guides/scan_template.py`, change `look()`, and run it. It prints lines read and matched.
- Prefer a time window with a wide margin, plus every line for the addresses, users or pages in question.
- Keep what looks dull but gives context: the hour before, errors, sign-ins, and the first and last lines.
- Pass the filter as `keep` to try_log_format and read what it would leave out, by day, status and action.
- load_log puts your plan to the investigator. Say plainly what the rest could still hold.

## Afterwards
- A 0 from a partly loaded file only means "not in the part". Answers carry that note; repeat it.
- To check the rest, scan the original file with a script. To cite lines it finds, load them with keep on line_no.
- Your scripts read the evidence; they never replace it. Don't load a file you made yourself as if it were evidence.
