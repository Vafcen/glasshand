# Glasshand: quality, tests and CI

Rule zero: **nothing reaches `main` without green CI**, and nothing runs on the real desktop before passing the manual nested-session checklist (§6).

## 1. Test pyramid

| Level | Where | What | Tools |
|---|---|---|---|
| Unit | any machine, no X | policy, rate limiter, audit redaction, keymap translation, view rendering/sanitising, diff, sensitive-field classifier, journal protocol, error mapping | pytest, hypothesis |
| Integration | Xvfb in CI (and locally with `xvfb-run`) | real XTest input into test apps, screenshots, EWMH, guardian release, AT-SPI on GTK3/GTK4 apps, MCP end-to-end over stdio | pytest, Xvfb, isolated D-Bus, test apps |
| Regression | Xvfb in CI | the two historical failures (§4), always-run, never skipped | pytest marks `regression` |
| GNOME | the "GNOME" workflow, started by hand (before a release, or after a change to what decides where input goes) | a real gnome-shell on X11 with real GNOME apps: everyday use is not refused, nothing is sent while the shell is modal, stop hotkeys | `scripts/ci-integration.sh start --gnome` |
| Manual | Xephyr nested session (§6) | GNOME behaviour that Xvfb cannot show | checklist |

Unit tests use fakes behind the `x11/connection.py` and `a11y/bus.py` facades, so they need neither X nor D-Bus.

## 2. Integration environment

Every integration test session starts:
1. `Xvfb :99 -screen 0 2560x2520x24 -nolisten tcp -noreset` (without `-noreset` the server resets when its last client disconnects and loses the monitors), then `xrandr --setmonitor` defines the user's layout (DP-0 2560x1440+0+0 primary, DP-3 1920x1080+315+1440), so multi-monitor mapping and dead zones are tested on every run. A second configuration with one 1280x800 monitor covers the simple case.
2. A fresh session bus: `dbus-run-session` (never the developer's own bus).
3. `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `XDG_RUNTIME_DIR` pointing to temp dirs (own dconf database, own stop file, own audit log).
4. `at-spi-bus-launcher` for that session (from `at-spi2-core`).
5. A minimal window manager with EWMH (`openbox` or `metacity` in CI) so `_NET_ACTIVE_WINDOW` and friends work.

**Test apps** (`tests/apps/`, run with the system Python + PyGObject from apt, outside the project venv, so the bridge itself never imports `gi`):
- `keylog_gtk3.py` / `keylog_gtk4.py`: a window with a text entry, a password entry, buttons, a checkbox, a long list and a dialog. Writes every key press/release and click it receives to a JSONL file for assertions.
- `slow_app.py`: blocks its main loop on demand (AT-SPI timeout tests).
- `focus_thief.py`: pops a dialog that steals focus after N ms (FOCUS_CHANGED tests).
- `fake_prompt.py`: window with WM_CLASS of a sensitive prompt (`gcr-prompter`) to test sensitive windows.
- A terminal (`xterm` for phase 2 deny tests; `gnome-terminal` for phase 3 prompt-detection tests if it works in CI, else VTE test app).

Invariant checked after **every** integration test (autouse fixture): `XQueryKeymap` reports no keys down and no mouse buttons down; the audit log contains no string typed in the test.

## 3. CI (GitHub Actions)

Runner `ubuntu-24.04` (matches Zorin OS 18 base). All actions pinned by commit SHA, `permissions: contents: read`, `concurrency` cancels superseded runs. Jobs on every push and PR:

| Job | Command | Fails on |
|---|---|---|
| lint | `ruff check` (rules: E, F, W, I, B, UP, S, SIM, RUF, PL, TID with banned APIs) + `ruff format --check` | any finding |
| types | `mypy --strict src tests` (only `x11/connection.py` gets `disallow_untyped_calls = false` for python-xlib) | any error |
| security | `bandit -r src -ll`, `pip-audit` on the locked set, static guard test (§4.2) | any medium+ finding, any known vuln |
| unit | `pytest -m "not integration"` with coverage | test failure or coverage below §5 |
| integration | `sudo unshare -n` + Xvfb stack (§2) + `pytest -m "integration or regression"` | failure, network attempt |
| semgrep | Semgrep OSS, rulesets `p/python`, `p/security-audit`, `p/secrets` + local rules in `.semgrep/` | any finding |

Weekly scheduled run: full suite + `pip-audit` (catches new CVEs in pinned deps).

CodeQL is not used: code scanning on this private repo needs GitHub Code Security, which the plan does not include. Semgrep OSS runs as a CLI in the job (no account, no upload of code).

Banned APIs via ruff `flake8-tidy-imports.banned-api`: `os.system`, `subprocess` (except in `launch` module, by per-file ignore), `gi`, `socket.socket` outside tests, `pickle`, `eval`/`exec` (bandit too).

## 4. Regression tests for the historical failures

### 4.1 Stuck keys (`tests/regression/test_no_stuck_keys.py`)

Each test ends by asserting no keys/buttons down (XQueryKeymap) within the stated time:

| Id | Scenario | Pass condition |
|---|---|---|
| K1 | Exception injected between modifier down and key down in `ctrl+shift+t` | all released when the step returns |
| K2 | SIGTERM to worker while typing 500 chars | released ≤ 200 ms |
| K3 | SIGKILL to worker right after a key-down (test hook pauses there) | guardian releases ≤ 200 ms |
| K4 | SIGSTOP worker after key-down | guardian releases ≤ `max_hold_ms` + 200 ms, worker killed, guardian exits non-zero (no restart) |
| K5 | SIGKILL guardian and worker together after a key-down | next start (and `glasshand release`) releases from the tmpfs journal |
| K6 | Guardian killed alone | worker releases and exits ≤ 200 ms |
| K7 | Drag interrupted by exception | button 1 up |
| K8 | Property-based: random batches of steps with random injected faults/signals (hypothesis) | invariant holds after every example |
| K9 | Keymap unchanged after typing non-ASCII text and unmappable chars | keymap identical (byte compare) |
| K10 | MCP client closes stdin mid-batch | released, process exits |

### 4.2 Accessibility settings / Orca (`tests/regression/test_no_a11y_toggle.py`)

| Id | Scenario | Pass condition |
|---|---|---|
| O1 | Static guard: grep `src/` for `screen-reader-enabled`, `toolkit-accessibility`, `ScreenReaderEnabled`, `gsettings`, `dconf`, `orca`, `import gi` | zero matches |
| O2 | Full integration suite under `dbus-monitor` in the isolated session | no `ca.desrt.dconf.Writer` calls; no `Set` on `org.a11y.Status` for `ScreenReaderEnabled` and none for `IsEnabled` |
| O3 | Snapshot `gsettings list-recursively` for `org.gnome.desktop.a11y*` and `org.gnome.desktop.interface` before/after the suite | identical |
| O4 | Process list during and after the suite | no `orca` process |
| O5 | Tripwire: test flips `ScreenReaderEnabled` externally (private nested session) | bridge stops AT-SPI traffic, logs `security`, does not revert |
| O5b | Unit: session connection drop or failed 5 s re-read | latch `a11y: off (tripwire lost)`, `security` event, calls refused without sending |
| O6 | Startup with AT-SPI bus missing | bridge starts, `A11Y_UNAVAILABLE` for a11y features, no attempt to start anything |

O5 must change `ScreenReaderEnabled` from outside the bridge, and `at-spi-bus-launcher` also turns `toolkit-accessibility` on when it is set. So O5 never runs on the job's session: the test starts its own nested, throw-away session (a private `dbus-daemon` with a minimal config, an `at-spi-bus-launcher` on it, `GSETTINGS_BACKEND=memory`, fresh XDG directories, no `DISPLAY`), runs the bridge against it and flips the property there; both daemons are killed by PID in `finally`. The O2-O4 guards watch only the main session and have **no exceptions**: any `Set` on `org.a11y.Status` or dconf write there fails the suite.

## 5. Coverage

Branch coverage, enforced in CI:
- `guardian/`, `input/`, `security/`, `a11y/sensitive.py`: **≥ 95 %**.
- Overall: **≥ 85 %**.
Lines excluded from coverage need a comment explaining why.

## 6. Manual testing in a nested session (before any use on the real desktop)

Goal: see GNOME behaviour with zero risk to the real session. The nested session must be **fully isolated**: its own D-Bus session bus, AT-SPI bus and dconf database. Starting a second gnome-shell on the *real* session bus could take over the real shell's D-Bus names and break the real session.

Setup (user runs it; Xephyr needs the `xserver-xephyr` package, installed by the user):
```
Xephyr :2 -screen 1600x900 -nolisten tcp &
env -i HOME=$HOME PATH=$PATH DISPLAY=:2 \
  XDG_CONFIG_HOME=$(mktemp -d) XDG_RUNTIME_DIR=$(mktemp -d) XDG_STATE_HOME=$(mktemp -d) \
  dbus-run-session -- bash -c 'gnome-shell --x11 & sleep 5; exec bash'
```
(If gnome-shell does not start nested on X11, use `mutter --x11` or `metacity`; the GNOME-specific items below are then marked "not verified".)

Checklist (record results in the PR). The GNOME workflow tests 1, 2, 8, 9 (text editor and calculator) and 10 (without polkit) automatically.
1. Bridge starts; hotkey grab succeeds inside Xephyr; `status` correct.
2. Emergency hotkey and `glasshand stop` both stop within 200 ms; actions refused afterwards.
3. Physical mouse/keyboard input inside Xephyr triggers `USER_ACTIVE`.
4. `kill -9` of the worker in mid-typing: no stuck keys in Xephyr **and** none in the host session.
5. a11y settings in the nested dconf unchanged; no Orca; gnome-shell alive after a 30-minute run of mixed `view`/`act`.
6. Typing into a GTK password field, a Firefox password field and a polkit-like prompt is refused; typing into a terminal and Nautilus is refused as not allowed.
7. Non-allowed windows masked in screenshots.
8. Xephyr with two RandR monitors in the user's layout (`Xephyr :2 -screen 2560x2520` + `xrandr --setmonitor`): clicks on m2 land correctly, dead-zone clicks return `OFF_SCREEN`.
9. Real apps from the allowlist: gedit, gnome-text-editor, Firefox: `view` returns usable trees, typical tasks cost what DESIGN.md estimates (record token counts).
10. With an allowed app focused, open the overview, the run dialog (Alt+F2) and, if possible, a polkit prompt: `act` with `type` or `key` answers `APP_NOT_ALLOWED` each time, and works again once it is closed.

Only after all pass: first real-desktop trial (PHASES.md phase 4), with a short allowlist, user present, hotkey tested first.

## 7. Branch and merge policy

- `main` is protected: changes only via PR, required checks = all CI jobs in §3, linear history, no force pushes, no direct pushes, branch up to date before merge.
- Work branches: `phase-N/<topic>` (this phase used `fase-1/diseno`, created before the switch to English). One small task per branch/PR when possible (PHASES.md task ids in the title).
- Commits authored as `Vafcen`; agent-made commits add the `Co-Authored-By` trailer.
- Agents never push to `main`, never merge, never skip hooks or checks.
- Branch protection is configured on GitHub by the user (Pro plan). A local `pre-push` hook that rejects pushes to `main` is added as a second line of defence.
- Tag releases only from `main` with green CI (phase 4).

## 8. Releasing

Releases are built by `.github/workflows/release.yml`, only from a tag. Nothing is uploaded to PyPI and the workflow uses no secret besides `GITHUB_TOKEN`.

**How to tag** (after the release PR is merged and CI on `main` is green):

1. Make sure `glasshand.__version__` (`src/glasshand/__init__.py`) is the version to release.
2. Optional local dry run of the version and reproducibility checks: `scripts/check-release.sh v0.1.0` (builds HEAD twice in clean temporary directories and compares the SHA-256 sums; run `uv sync` first, then it works offline).
3. `git tag -a v0.1.0 -m "glasshand 0.1.0" <commit on main>` and `git push origin v0.1.0`. The "Release" workflow can also be started by hand (`workflow_dispatch`) as a dry run: it builds and verifies but never publishes.

**What is checked**, in this order; any failure stops the release:

1. `verify`: the tag equals `v` + `__version__`, the tagged commit is on `main`, and `ci.yml` has a successful push run for that commit.
2. `build` (two independent jobs) and `reproducible`: both build the sdist and the wheel with `uv build`, with `SOURCE_DATE_EPOCH` set to the commit date and the build backend pinned by version in `pyproject.toml`. The SHA-256 sums of both builds must be identical.
3. `assets`: the CycloneDX 1.5 SBOM of the locked runtime dependencies (`glasshand.cdx.json`, from `uv export --format cyclonedx1.5 --no-dev --locked`), `requirements-hashes.txt` (locked runtime dependencies plus the wheel, all with hashes) and `SHA256SUMS`.
4. `publish`: the only job with `contents: write`; it creates a **draft** GitHub release with those files. Review it and publish it by hand.

**How a user verifies a release**: download all files of the release into one directory, then

```
sha256sum --check SHA256SUMS
uv venv --python 3.12 venv
uv pip install --python venv --require-hashes -r requirements-hashes.txt
```

The second command installs the wheel and every dependency only if each file matches its hash. To check reproducibility, check out the tag and run `scripts/check-release.sh <tag>`: the printed sums must equal the wheel and sdist lines of `SHA256SUMS`.
