"""pytest fixtures: evidence recording, a clean login limiter per test, and a pre-flight check."""
import pathlib
import re

import pytest
import requests

from audit_lib import BASE_URL, Recorder, reset_limiter, restore_seed_state, target_sql

EVIDENCE = pathlib.Path(__file__).parent / "evidence"


def pytest_sessionstart(session):
    try:
        requests.get(BASE_URL + "/", verify=False, timeout=10)
    except requests.RequestException as exc:
        pytest.exit(f"Target not reachable at {BASE_URL}: start it with `docker compose up --build` ({exc})", 2)
    try:
        target_sql("SELECT 1 AS ok")
    except Exception as exc:  # noqa: BLE001
        pytest.exit(f"Cannot reach the target database (see README, 'Database access'): {exc}", 2)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    if rep.when == "call":
        item.rep_call = rep


@pytest.fixture(autouse=True)
def clean_state():
    """Each test starts with an empty login limiter and the seeded user/account status."""
    reset_limiter()
    restore_seed_state()
    yield
    reset_limiter()
    restore_seed_state()


@pytest.fixture
def rec(request):
    """Records every HTTP exchange of the test and writes it to evidence/<file>/<test>.md."""
    doc = (request.node.function.__doc__ or "").strip()
    recorder = Recorder(request.node.name)
    yield recorder
    rep = getattr(request.node, "rep_call", None)
    if rep is None:
        return
    verdict = "PASSED" if rep.passed else "FAILED"
    folder = EVIDENCE / pathlib.Path(request.node.fspath).stem.replace("test_", "")
    folder.mkdir(parents=True, exist_ok=True)
    body = [f"# {request.node.name}", "", f"**Test result:** {verdict} "
            "(tests assert the secure behaviour; FAILED means the weakness is present)", ""]
    if doc:
        body += [doc, ""]
    body += ["```text", *recorder.lines, "```"]
    if not rep.passed:
        crash = getattr(rep.longrepr, "reprcrash", None)
        msg = crash.message if crash else str(rep.longrepr).splitlines()[-1]
        msg = re.sub(r"\x1b\[[0-9;]*m", "", msg).replace("\n", " ")
        body += ["", f"**Assertion:** `{msg}`"]
    (folder / f"{request.node.name}.md").write_text("\n".join(body) + "\n", encoding="utf-8")
