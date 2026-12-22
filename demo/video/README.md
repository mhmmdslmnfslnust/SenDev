# Dashboard walkthrough video

`dashboard-walkthrough.mp4` is a ~26 second automated recording of the
local demo dashboard: filtering by decision type, opening a `BLOCK` run to
show its findings and rationale, opening an `AUTO_REMEDIATE` run, and an
`ACCEPT_CLEAN` run. It's driven by Playwright, not hand-recorded, so it can
be regenerated any time the dashboard or demo data changes (e.g. once you
have real runs from the live GitHub Actions pipeline instead of the
offline fixtures).

## Regenerating it

```bash
# 1. Build fresh demo data + the dashboard site (from the repo root)
python demo/simulate_run.py clean
python demo/simulate_run.py secret-leak
python demo/simulate_run.py fixable-dependency
python demo/simulate_run.py sql-injection-and-vuln-deps --dashboard

# 2. Serve it
python -m http.server --directory demo/local-dashboard-data/site 8743

# 3. In another terminal: install Playwright once, then record
cd demo/video
npm init -y && npm install playwright
npx playwright install chromium
node record_dashboard_demo.js    # writes a .webm under ./out/

# 4. (Optional) convert to mp4 - the ffmpeg bundled with Playwright only
#    supports webm/vp9, so use a full build instead, e.g.:
pip install imageio-ffmpeg
python -c "import imageio_ffmpeg; print(imageio_ffmpeg.get_ffmpeg_exe())"
# then: <that ffmpeg path> -i out/<file>.webm -c:v libx264 -pix_fmt yuv420p dashboard-walkthrough.mp4
```

To point the recording at the real, live dashboard instead of the local
demo data, change `BASE_URL` in `record_dashboard_demo.js` to your GitHub
Pages URL and skip steps 1-2.
