---
name: make-skill
description: Turns an output the investigator liked into a reusable skill, so the same kind of output can be made in later cases. Use when they say to make a skill, save this format, or do it this way every time.
---
# Make a skill

A skill is a short set of steps that makes the same kind of output from different evidence. You draft it; only an
administrator can install it, after reading it.

1. Ask what should stay the same next time (layout, columns, order, tone, checks) if the example doesn't show it.
2. Write `skills/NAME/SKILL.md` in your workspace. NAME is lowercase words with hyphens. It starts with:
   ```
   ---
   name: NAME
   description: What it makes. Use when the investigator asks for ...
   ---
   ```
   Then: the output and where it is saved, its exact layout, the steps, the checks before it is handed over, and what
   to do when evidence is missing. Keep it under 80 lines. A template or script goes next to it, named in the steps.
3. Leave out everything from this case: names, addresses, accounts, hashes, file names, times, results. Write
   placeholders such as HOST. Never copy text from evidence into a skill, and never weaken the investigation rules.
4. `rir-skill check skills/NAME` and fix what it reports.
5. Try it: follow only what the draft says and make the output again. Fix what was unclear.
6. Show the investigator the draft and give them the command: `sudo rir-skill add` with the folder's full path.
