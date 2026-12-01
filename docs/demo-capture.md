# Recording the demo GIF

There is no `demo.gif` in this repo yet. This file is the exact capture
script so anyone can record a real one. Do not fake a demo: a GIF must
show the actual tool running.

## What to record

A single terminal session, under 15 seconds, showing:

1. `python3 windows_persistence_hunter.py --json examples/sample-infected.json` (about 5 seconds)
2. `python3 windows_persistence_hunter.py --json examples/sample-infected.json --format json | head -30` (about 3 seconds)
3. `python3 windows_persistence_hunter.py --json examples/sample-clean.json --fail-on high; echo "exit: $?"` (about 3 seconds)

The infected sample must score 0/100, grade F, with 13 findings (10 high,
3 medium). The clean sample must pass `--fail-on high` with exit
code 0. If either does not match, stop and fix the tool or the sample
before recording.

Keep the commands short and the output readable. No typing mistakes,
no scrolling, no extra windows.

## Capture settings

- Terminal size: **100 columns x 28 rows**
- Font: a monospace font at 14-16 pt so text stays legible at GIF size
- Theme: dark background with light text (matches the banner)
- Shell prompt: keep it short, e.g. `$`
- Working directory: the repo root, so the command is just
  `python3 windows_persistence_hunter.py ...`

## Suggested tools

- **asciinema** (terminal recording, then convert):
  `asciinema rec demo.cast`, run the three commands, `Ctrl-D` to stop.
  Convert with `agg demo.cast demo.gif` (asciinema-agg).
- **VHS** (scripted, reproducible): write a `demo.tape` file with the
  three commands and `vhs demo.tape`. This is the recommended route
  because the tape file can be committed and re-run.
- **ScreenToGif** (Windows) or **peek** (Linux): record the terminal
  window directly, then trim to the three commands.

Example `demo.tape` for VHS:

```
Output demo.gif
Set Shell "bash"
Set FontSize 16
Set Width 1000
Set Height 560
Type "python3 windows_persistence_hunter.py --json examples/sample-infected.json"
Enter
Sleep 5s
Type "python3 windows_persistence_hunter.py --json examples/sample-infected.json --format json | head -30"
Enter
Sleep 3s
Type "python3 windows_persistence_hunter.py --json examples/sample-clean.json --fail-on high; echo \"exit: $?\""
Enter
Sleep 3s
```

## Size budget

- Target: **under 5 MB**, ideally under 2 MB.
- Reduce colours to 128 or fewer, drop the frame rate to 10 fps, and
  crop to the terminal window only.
- With `gifsicle`: `gifsicle -O3 --colors 128 demo.gif -o demo-small.gif`
- With `ffmpeg`: `ffmpeg -i demo.gif -vf "fps=10,scale=1000:-1:flags=lanczos,split[s0][s1];[s0]palettegen=max_colors=128[p];[s1][p]paletteuse" demo-small.gif`

## Publishing

1. Save the finished GIF as `assets/demo.gif` in the repo root.
2. Add it to the README in the Demo section, in place of the static
   preview, with alt text
   `Demo: Windows Persistence Hunter grading the infected sample 0 out of 100, grade F, in the terminal`.
3. Commit the VHS tape file as `docs/demo.tape` too, so the recording
   can be reproduced.
