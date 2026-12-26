import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from builders import ago, cluster, cond, crd, custom, pod

from superx import cli
from superx.cluster import Cluster, ConnectionProblem
from superx.engine import scan
from superx.history import History, score
from superx.server import Monitor, Server, load_token
from superx.views import TABLES, View

RECORDED = str(Path(__file__).parent / "data" / "broken-cluster.json.gz")
CRASH = {"waiting": {"reason": "CrashLoopBackOff"}}


def sick(name="web-1"):
    return pod(name, state=CRASH, last={"exitCode": 1, "reason": "Error", "finishedAt": ago(30)}, restarts=3)


def report(*pods, **more):
    return scan(cluster(pods=list(pods), **more), logs=False, only=["POD-CRASHLOOP"])


# ---------------------------------------------------------------- history
def test_issue_opens_stays_and_is_solved():
    h = History(":memory:")
    h.record("c", 100, report(sick()))
    h.record("c", 200, report(sick()))
    assert [(i["first_seen"], i["last_seen"], i["resolved"]) for i in h.issues("c", 0)] == [(100, 200, None)]
    h.record("c", 300, report())
    assert h.issues("c", 0)[0]["resolved"] == 300
    h.record("c", 400, report(sick()))  # it comes back: a new life, the old one stays in the history
    assert [i["first_seen"] for i in h.issues("c", 0)] == [400, 100]
    assert h.issues("other", 0) == []


def test_nothing_is_solved_when_it_could_not_be_checked():
    h = History(":memory:")
    h.record("c", 100, report(sick()))
    h.record_error("c", 200, "no answer")
    h.record("c", 300, report(errors={"pods": "not allowed (RBAC)"}))
    assert h.issues("c", 0)[0]["resolved"] is None
    assert [s["ok"] for s in h.series("c", 0)] == [1, 0, 1]


def test_old_scans_can_be_opened_and_are_removed_after_the_retention():
    h = History(":memory:")
    first = h.record("c", 100, report(sick()))
    h.record("c", 150, report(sick()))
    assert h.report("c", first)["findings"][0]["id"] == "POD-CRASHLOOP"
    assert h.report("other", first) is None
    assert h.db.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == 1  # same issues, one stored report
    h.record("c", 900, report())
    h.prune(500)
    assert h.report("c", first) is None and len(h.series("c", 0)) == 1


def test_long_ranges_keep_the_worst_scan():
    h = History(":memory:")
    for i in range(500):
        h.record("c", i, report(sick()) if i == 250 else report())
    thin = h.series("c", 0, points=50)
    assert len(thin) == 50 and min(s["score"] for s in thin) < 100


def test_score():
    assert score(report().findings) == 100
    assert 100 > score(report(sick()).findings) > score(report(sick("a"), sick("b"), sick("d")).findings) > 0


# ---------------------------------------------------------------- views
@pytest.fixture(scope="module")
def view():
    c = Cluster.load(RECORDED)
    return View(c, scan(c))


def test_every_object_of_every_menu_can_be_opened(view):
    menus = {i["id"]: i for g in view.menus() for i in g["items"]}
    assert {f"cr:{x['metadata']['name']}" for x in view.c.list("customresourcedefinitions")} <= set(menus)
    seen = 0
    for name, menu in menus.items():
        table = view.table(name)
        assert len(table["rows"]) == menu["count"]
        for row in table["rows"]:
            detail = view.detail(row["ref"])
            assert detail["name"] == row["name"] and len(row["cells"]) == len(table["columns"])
            json.dumps(detail)
            seen += 1
    assert seen == len(view.refs) > 500


def test_every_related_object_and_issue_can_be_opened(view):
    for links in view.links.values():
        assert all(view.detail(other) for _, other in links)
    assert all(f["ref"] is None or view.detail(f["ref"]) for f in view.findings)
    assert all(view.map(n["metadata"]["name"]) for n in view.c.list("namespaces"))
    assert len(view.fleet()["pods"]) == len(view.c.list("pods"))


def test_all_collected_types_have_a_menu():
    from superx.cluster import RESOURCES
    assert set(RESOURCES) | {"customresourcedefinitions"} == set(TABLES)


def test_custom_resource_page_links_to_its_pod():
    crash = sick("main-0")
    crash["metadata"]["ownerReferences"] = [{"kind": "Database", "name": "main", "uid": "uid-main", "controller": True}]
    c = cluster(customresourcedefinitions=[crd()], customresources=[custom(status={"conditions": [cond("Ready", "False")]})], pods=[crash])
    page = View(c, scan(c, logs=False)).detail("cr:databases.acme.example.com/shop/main")
    assert page["sev"] == "HIGH"
    assert [x["ref"] for r in page["related"] if r["relation"] == "Created" for x in r["items"]] == ["pods/shop/main-0"]


def test_search(view):
    assert view.search("deployment crash")[0]["name"] == "crash-app"
    assert view.search("") == []


# ---------------------------------------------------------------- web server
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


@pytest.fixture
def site(tmp_path):
    monitor = Monitor(History(tmp_path / "h.db"), snapshot=RECORDED)
    monitor.scan_once()
    server = Server(("127.0.0.1", 0), monitor, "right-token")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)

    def call(path, token="right-token", data=None, **headers):
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(f"http://127.0.0.1:{server.server_address[1]}{path}", data=data, headers=headers)
        try:
            with opener.open(request, timeout=10) as answer:
                return answer.status, answer.headers, answer.read()
        except urllib.error.HTTPError as answer:
            return answer.code, answer.headers, answer.read()
    yield call
    server.shutdown()
    server.server_close()


def test_nothing_is_shown_without_the_token(site):
    for path in ("/api/state", "/api/findings", "/api/report", "/api/object?ref=x", "/app.js", "/api/history"):
        assert site(path, token=None)[0] == 401
        assert site(path, token="wrong")[0] == 401
    status, _, body = site("/", token=None)
    assert status == 401 and b"Access token" in body and b"not correct" not in body
    assert b"not correct" in site("/?token=wrong", token=None)[2]
    assert site("/", token=None, Cookie="superx_1=right-token; x")[0] == 401


def test_sign_in_with_the_address(site):
    status, headers, _ = site("/?token=right-token", token=None)
    cookie = headers["Set-Cookie"]
    assert status == 303 and headers["Location"] == "/"
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie and "right-token" not in cookie
    assert site("/api/state", token=None, Cookie=cookie.split(";")[0])[0] == 200


def test_api(site):
    state = json.loads(site("/api/state")[2])
    assert state["ready"] and state["objects"]["pods"] == 26 and 0 < state["score"] < 100
    assert json.loads(site("/api/table?id=pods")[2])["columns"][0] == "Status"
    assert json.loads(site("/api/history?range=1h")[2])["scans"][0]["ok"] == 1
    scan_id = json.loads(site("/api/history?range=1h")[2])["scans"][0]["id"]
    assert json.loads(site(f"/api/history/scan?id={scan_id}")[2])["findings"]
    assert site("/api/report?format=json")[1]["Content-Disposition"].endswith('.json"')
    for path in ("/api/table?id=nope", "/api/object?ref=../../etc", "/api/history/scan?id=x", "/api/nope", "/../server.py", "/%2e%2e/server.py"):
        assert site(path)[0] == 404


def test_headers_forbid_foreign_content(site):
    headers = site("/")[1]
    assert "default-src 'none'" in headers["Content-Security-Policy"] and headers["X-Content-Type-Options"] == "nosniff"


def test_scan_button_needs_a_header_that_other_websites_cannot_send(site):
    assert site("/api/scan", data=b"")[0] == 401
    assert site("/api/scan", data=b"", **{"X-SuperX": "1"})[0] == 202


def test_page_never_uses_html_from_the_cluster():
    script = (Path(cli.__file__).parent / "web" / "app.js").read_text("utf-8")
    assert not [word for word in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(") if word in script]


def test_cluster_outage_keeps_the_last_good_scan():
    class Reader:
        context, configuration, broken = "c", type("X", (), {"host": "https://h"}), False

        def collect(self, namespaces, custom):
            if self.broken:
                raise ConnectionProblem("refused", "Cannot reach the API server", "Start it")
            return cluster({"context": "c", "server": "https://h"}, pods=[sick()])
    monitor = Monitor(History(":memory:"), Reader, scan_options={"logs": False})
    monitor.scan_once()
    Reader.broken = True
    monitor.scan_once()
    state = monitor.state()
    assert state["error"]["hint"] == "Start it" and state["ready"]
    assert [s["ok"] for s in monitor.history.series(monitor.cluster_id, 0)] == [1, 0]
    Reader.broken = False
    monitor.scan_once()
    assert monitor.state()["error"] is None


def test_token_file_is_private_and_stays_the_same(tmp_path):
    token = load_token(tmp_path / "data")
    assert len(token) >= 32 and load_token(tmp_path / "data") == token
    assert (tmp_path / "data" / "token").stat().st_mode & 0o077 == 0


def test_serve_options(tmp_path, capsys):
    with pytest.raises(SystemExit):
        cli.main(["serve", "--interval", "1"])
    assert cli.main(["serve", "--from-snapshot", RECORDED, "--tls-cert", "x", "--data-dir", str(tmp_path)]) == 2
    assert "together" in capsys.readouterr().err
    assert cli.build_parser().parse_args(["serve"]).host == "0.0.0.0"

