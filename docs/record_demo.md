# Recording the demo GIF

Goal: a 20-30 second GIF at `docs/demo.gif` that shows `triage` ranking Juice Shop's vulnerable
dependencies. It uses `--no-llm`, so it's free and needs no API key.

## Tool

[ScreenToGif](https://www.screentogif.com/) (free, Windows). Install it with
`winget install NickeManarin.ScreenToGif` or from the website.

## Terminal setup

- Windows Terminal with PowerShell, font **Cascadia Mono, size 11**.
- Window size **200 columns x 26 rows**. The table is 199 characters wide, so anything narrower
  wraps the rows. In Windows Terminal: Settings > Startup > Launch size, columns 200, rows 26, then
  open a new window.
- A dark theme reads best in a GIF. Close other tabs so the tab bar is plain.

## Before recording (not on camera)

Run the scan once so the OSV and registry lookups are cached and the recorded run is instant:

```powershell
pipx install git+https://github.com/Working-Sleet/Dependency-Triage-Agents
pipx ensurepath                 # first time only, then open a new terminal so `triage` is found
cd $HOME\Desktop
git -C juice-shop pull          # or: git clone --depth 1 https://github.com/juice-shop/juice-shop
triage juice-shop --no-llm > $null
Clear-Host
```

The cache lives in a `.cache` folder in the current directory, so record from the same folder
(`$HOME\Desktop`).

## Recording (20-30 seconds)

1. Open ScreenToGif > **Recorder**, drag the frame over the terminal window, set **15 fps**.
2. Press record (F7), wait one second, then type at a normal pace:

   ```powershell
   triage juice-shop --no-llm | Select-Object -First 22
   ```

   `Select-Object -First 22` shows the header, the summary line and the top 17 rows, so the whole
   table fits on screen without scrolling.
3. Leave the result on screen for **8-10 seconds** so people can read the top rows (jsonwebtoken
   and marsdb critical, jws found via the lockfile, the "lockfile" and "via ..." columns).
4. Stop (F8).

## Exporting

1. In the ScreenToGif editor, delete any dead frames at the start and end. Keep it under 30 seconds.
2. **File > Save as > Gif**, encoder **ScreenToGif (2.0)**, quality around 10, and tick
   "Detect unchanged pixels" to keep the file small. Aim for under 5 MB so GitHub shows it inline.
3. Save as `docs\demo.gif` in the repo folder. The README already points there.

If the file is too big, record at 10 fps, or shrink the window to 26 rows and crop out the
title bar.
