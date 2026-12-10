"""Release pipeline invariants (docs/QUALITY.md, Releasing): entry point, version, workflow."""

import importlib
import re
import sys
import tomllib
from pathlib import Path

from glasshand import __main__ as cli
from glasshand import __version__
from glasshand.guardian.supervisor import worker_argv

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _jobs() -> dict[str, str]:
    """Split the workflow text into its jobs (two-space-indented keys under ``jobs:``)."""
    _, _, tail = WORKFLOW.partition("\njobs:\n")
    jobs: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in tail.splitlines():
        match = re.fullmatch(r"  ([a-z][a-z0-9_-]*):", line)
        if match:
            current = jobs.setdefault(match.group(1), [])
        elif current is not None:
            current.append(line)
    return {name: "\n".join(lines) for name, lines in jobs.items()}


def _run_scripts() -> list[str]:
    """The text of every ``run:`` step (inline or block)."""
    scripts: list[str] = []
    lines = WORKFLOW.splitlines()
    for index, line in enumerate(lines):
        match = re.match(r"^(\s*)(?:- )?run:(.*)$", line)
        if not match:
            continue
        indent = len(match.group(1))
        body = [match.group(2)]
        for following in lines[index + 1 :]:
            if following.strip() and len(following) - len(following.lstrip()) <= indent:
                break
            body.append(following)
        scripts.append("\n".join(body))
    return scripts


def test_version_is_a_release_version() -> None:
    assert re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", __version__)


def test_entry_point_runs_main() -> None:
    target = PYPROJECT["project"]["scripts"]["glasshand"]
    module_name, _, attribute = target.partition(":")
    assert getattr(importlib.import_module(module_name), attribute) is cli.main


def test_worker_command_line_does_not_depend_on_the_entry_point() -> None:
    # The guardian starts the worker as `<python> -P -m glasshand worker`, so it works the same
    # when the guardian itself was started through the installed `glasshand` executable.
    argv = worker_argv(7)
    # -P: nothing is imported from the working directory, whatever project the client has open.
    assert argv[:4] == [sys.executable, "-P", "-m", "glasshand"]
    assert argv[4:] == ["worker", "--journal-fd", "7"]
    assert importlib.util.find_spec("glasshand.__main__") is not None


def test_build_backend_is_pinned_by_version() -> None:
    requires = PYPROJECT["build-system"]["requires"]
    assert all(re.fullmatch(r"[A-Za-z0-9_.-]+==\d+(\.\d+)*", req) for req in requires)


def test_release_triggers_are_tags_and_manual_dry_run_only() -> None:
    triggers = WORKFLOW.partition("\npermissions:")[0]
    assert re.search(r'^\s+tags:\s*\n\s+- "v\*"\s*$', triggers, re.MULTILINE)
    assert "workflow_dispatch:" in triggers
    assert "branches:" not in triggers
    assert "pull_request" not in WORKFLOW


def test_only_the_publish_job_can_write() -> None:
    assert re.search(r"^permissions:\n  contents: read\n", WORKFLOW, re.MULTILINE)
    assert "write-all" not in WORKFLOW
    jobs = _jobs()
    assert "publish" in jobs
    writers = [name for name, text in jobs.items() if re.search(r":\s*write\s*$", text, re.M)]
    assert writers == ["publish"]
    assert re.search(r"^\s+contents: write\s*$", jobs["publish"], re.MULTILINE)
    # A dry run never publishes.
    assert "if: github.event_name == 'push'" in jobs["publish"]


def test_every_action_is_pinned_by_a_commit_sha() -> None:
    uses = re.findall(r"^\s*(?:- )?uses:\s*(\S+)", WORKFLOW, re.MULTILINE)
    assert uses
    for reference in uses:
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", reference), reference


def test_no_expression_is_interpolated_into_a_script() -> None:
    scripts = _run_scripts()
    assert scripts
    assert all("${{" not in script for script in scripts)


def test_no_pull_request_target_and_no_secrets_but_the_token() -> None:
    assert "pull_request_target" not in WORKFLOW
    assert set(re.findall(r"secrets\.(\w+)", WORKFLOW)) <= {"GITHUB_TOKEN"}
    assert "pypi" not in WORKFLOW.lower()


def test_check_release_script_is_executable() -> None:
    script = ROOT / "scripts" / "check-release.sh"
    assert script.stat().st_mode & 0o100
    assert script.read_text(encoding="utf-8").startswith("#!/usr/bin/env bash\n")
