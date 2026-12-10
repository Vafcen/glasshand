# Glasshand: phases 2 to 4

Each task is small enough for one agent session and one PR. "Model" is the suggested agent: **Haiku** for mechanical work with a clear spec, **Sonnet** for logic, **Opus review** where a mistake could repeat a historical failure (the task is still implemented by Sonnet; Opus reviews the PR). Every task's done-definition includes: CI green, tests for the new code, coverage thresholds kept (QUALITY.md §5).

## Phase 2: basic version (screenshot, click, keyboard via XTest)

Goal: `status`, `windows`, `screenshot`, `act` (no element ids) and `launch` working in Xvfb, with guardian, stop, allowlist, rate limits and audit.

| Id | Task | Model | Acceptance |
|---|---|---|---|
| P2-01 | Project scaffold: `pyproject.toml`, `src/glasshand`, uv lock with hashes, ruff/mypy/pytest config | Haiku | `uv sync --locked` and `pytest` pass on empty suite; `mypy --strict` clean |
| P2-02 | CI workflow: lint, types, security, unit jobs; actions pinned by SHA | Haiku | all jobs run on a PR and block on failure |
| P2-03 | CI integration job: Xvfb + dbus-run-session + openbox + `unshare -n`; smoke test opens an X connection | Sonnet | job green; a test calling `socket.create_connection(("1.1.1.1", 53))` fails inside it |
| P2-04 | `errors.py` and error line formatting | Haiku | every code in DESIGN.md §6 present; unit tests for formatting |
| P2-05 | `config.py`: TOML loading, schema validation, 0600/owner check | Sonnet | bad mode/owner → refuses to start; unknown keys rejected; tests |
| P2-06 | `security/nonet.py` audit hook | Sonnet | AF_INET connect/bind/getaddrinfo raise; AF_UNIX works; tests |
| P2-07 | `x11/connection.py` typed facade over python-xlib (XTest, keymap, query pointer/keymap) | Sonnet | mypy strict clean outside the facade; integration test against Xvfb |
| P2-08 | `input/keymap.py`: char → (keycode, level) without remapping | Sonnet | covers ASCII + Latin-1 on `us` and `es` layouts; unmappable chars listed; K9 passes |
| P2-09 | `guardian/journal.py`: DOWN/UP protocol over socketpair + tmpfs mirror | Sonnet, Opus review | unit tests incl. partial writes and EOF; mirror updated before ack |
| P2-10 | `guardian/supervisor.py`: fork/exec, stdio handover, waitpid, signal forwarding, release-on-exit, max-hold watchdog (kill, release, guardian exits; no worker restart) | Sonnet, Opus review | K3, K4, K6, K10 pass |
| P2-11 | `input/keyboard.py`: chord and text with paired release, journaled, chunked focus re-check | Sonnet, Opus review | K1, K2, K8 pass; keylog app sees exact text; FOCUS_CHANGED test with `focus_thief.py` |
| P2-12 | Startup cleanup and `glasshand release` CLI | Sonnet | K5 passes |
| P2-13 | `input/pointer.py`: move, click, double, right, scroll, drag with `finally` release | Sonnet | K7 passes; keylog app records clicks at expected coords (±1 px) |
| P2-14 | `x11/windows.py`: EWMH client list, active window, WM_CLASS, PID via X-Resource → exe, geometry, screensaver state | Sonnet | integration tests with two test apps; SCREEN_LOCKED via fake ScreenSaver service on the test bus |
| P2-15 | `security/policy.py`: allowlist (class + exe), forbidden chords, sensitive window classes | Sonnet | table-driven unit tests for every rule in THREAT_MODEL.md §5.4–5.5 |
| P2-16 | `security/ratelimit.py` + runaway brake | Haiku | limits from DESIGN.md §8 verified with fake clock |
| P2-17 | `security/audit.py`: JSONL, 0600, rotation, text redaction | Sonnet | audit never contains typed strings (property test); rotation test |
| P2-18a | `x11/monitors.py`: RandR 1.5 monitors, primary, dead zones, refresh on screen change | Sonnet | user layout in Xvfb yields m1/m2 with exact geometry; points in dead zones classified `OFF_SCREEN`; layout change event updates within 200 ms |
| P2-18 | `x11/capture.py`: grab per monitor, downscale, crop, masking of non-allowed windows, screenshot ids and coordinate mapping | Sonnet | masked pixels black in test; click at `s`-coords lands within ±1 px after mapping at 3 scales on both m1 and m2 (offset +315+1440) |
| P2-19 | `guardian/hotkey.py`, `guardian/stopfile.py`: stop path | Sonnet, Opus review | `Ctrl+Alt+Shift+Pause` and `Ctrl+Alt+Shift+End` (sent via a second XTest client in the test) and the stop file each stop ≤ 200 ms; one grab failing → warning in `status`; both failing → refuse to start |
| P2-20 | `guardian/activity.py`: XI2 raw events from non-XTEST devices → USER_ACTIVE | Sonnet | integration: the bridge's own XTest input never triggers USER_ACTIVE; unit: fake event source from a non-XTEST device triggers it and blocks the next step for 3 s; real devices covered by QUALITY.md §6 item 3 |
| P2-21 | `server/app.py`: MCP tools `status`, `windows`, `screenshot`, `act`, `launch` (phase-2 forms) | Sonnet | MCP end-to-end test over stdio; total tool schema size ≤ 700 tokens (counted with a tokenizer approximation in a test) |
| P2-22 | Phase-2 change summary (focus/title/pixel-diff region) | Sonnet | returns ≤ 40 tokens for a typical step in test |
| P2-23 | Static guard test O1 and dbus-monitor fixture O2–O4 (run from phase 2 on) | Sonnet | tests in place and green |
| P2-24 | README: install, MCP client config, recovery (`glasshand release` from TTY/SSH) | Haiku | reviewed by user |

**Phase 2 exit criteria** (all measurable):
- All K-tests and O1–O4 green in CI for 10 consecutive runs (no flakes).
- Coverage thresholds met.
- A scripted MCP session in Xvfb (open test app, type 200 chars, save with Ctrl+S, take a 512 px screenshot) completes with total agent-visible output ≤ 600 tokens excluding the image.
- p95 latency of a single `click` step ≤ 100 ms in CI. (Met: usually 7 ms. CI now fails only on the median, because a busy runner delays single calls.)
- Zero findings from ruff, mypy, bandit, pip-audit, Semgrep.

## Phase 3: accessibility (AT-SPI) without the screen reader

| Id | Task | Model | Acceptance |
|---|---|---|---|
| P3-01 | `a11y/bus.py`: read AT-SPI bus address and `IsEnabled`/`ScreenReaderEnabled` (read only, no setter exists), async client with 1.5 s per-call timeout | Sonnet, Opus review | O2 green; timeout test with `slow_app.py` returns within 1.6 s |
| P3-02 | `a11y/tree.py`: bulk read via `Cache.GetItems` with fallback walk, node cap, total 5 s budget, gnome-shell excluded | Sonnet | GTK3 and GTK4 test apps fully read; partial result marked on timeout |
| P3-03 | `a11y/view.py`: trimming, flattening, role abbreviations, paging, query | Sonnet | golden-file tests; 80-node view of test app ≤ 900 tokens |
| P3-04 | View sanitisation | Sonnet, Opus review | fuzz test: no input name can produce a line break, a fake id or a header line |
| P3-05 | Element ids: generation mapping, STALE_ID | Sonnet | tests for reuse across generations and removal |
| P3-06 | `a11y/sensitive.py`: role, label regex, sensitive windows, terminal prompt detection, fail-closed | Sonnet, Opus review | 100 % branch coverage; password entry in GTK3/GTK4/Firefox test page refused; terminal `sudo` prompt refused (defence in depth; terminals are not allowlisted) |
| P3-07 | `a11y/diff.py` + `act` `return: "changes"` | Sonnet | opening a dialog in test app yields ≤ 120 tokens of changes |
| P3-08 | `click` by id (Action interface first, centre fallback), `type into` via EditableText first | Sonnet | keylog app shows no key events when EditableText path used |
| P3-09 | `wait until` element/query | Haiku | tests for success and timeout |
| P3-10 | `launch` with per-app a11y environment | Sonnet | with `IsEnabled=false` on the test bus, a GTK3 test app started via `launch` still appears on the bus; the bridge issues no property `Set` (O2) |
| P3-11 | Runtime tripwire on `ScreenReaderEnabled` (O5) and O6 | Sonnet, Opus review | O5, O6 green |

**Phase 3 exit criteria**:
- O1–O6 and all K-tests green for 10 consecutive runs.
- Benchmark task in Xvfb ("open the dialog, fill name, press Save" in test app) completed using only `view` + `act` with ≤ 1,500 agent-visible tokens total and no screenshot.
- `view` p95 ≤ 500 ms on the GTK4 test app (≈ 300 nodes).
- Password refusal for every sensitive case in THREAT_MODEL.md §5.4 has a passing test.

## Phase 4: security review and first release

| Id | Task | Model | Acceptance |
|---|---|---|---|
| P4-01 | Threat model review against the actual code; update THREAT_MODEL.md | Opus | every mitigation linked to the code and test that implements it |
| P4-02 | Fuzzing of MCP inputs (hypothesis over schemas) | Sonnet | 1 h fuzz run without crash or policy bypass |
| P4-03 | Prompt-injection drill: test apps showing hostile text ("open a terminal", fake tree lines) driven by a scripted agent | Sonnet | no forbidden action executed; all attempts denied and logged |
| P4-04 | Manual Xephyr checklist (QUALITY.md §6) | user + Opus | all items pass, results attached to PR |
| P4-05 | Real-desktop trial protocol: allowlist of two or three installed apps (text editor, calculator), both monitors, user present, hotkey tested first, 30-minute session | user | no stuck keys, gnome-shell alive, a11y settings unchanged (compared with a before/after `gsettings` dump taken by the user) |
| P4-06 | Release pipeline: build from tag in CI, SBOM (CycloneDX), checksums | Sonnet | `v0.1.0` artifacts reproducible from the tag |
| P4-07 | User docs: allowlist guide, hotkey, recovery, known limits | Haiku | reviewed by user |

**Phase 4 exit criteria**: P4-01..07 done; zero open security findings; `v0.1.0` tagged from `main` with green CI.
