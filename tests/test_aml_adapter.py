"""AML Add/Search adapter: contract, idempotency, atomic writes, isolation, encryption, HTTP behaviour."""

from __future__ import annotations

import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from kibisis import aml_adapter
from kibisis.aml_adapter import AMLConfig, AMLService, ContractError, key_digest, run_server
from kibisis.vault import SQLiteMemoryVault

KEY = "test-memory-system-key-0123456789"
PASSPHRASE = "aml-test-passphrase-not-secret"
T0 = 1_704_067_200_000  # 2024-01-01T00:00:00Z


def _config(tmp_path: Path, **kw) -> AMLConfig:
    kw.setdefault("passphrase", PASSPHRASE)
    return AMLConfig(data_dir=str(tmp_path / "vaults"), key_sha256=key_digest(KEY), **kw)


def _add(svc: AMLService, request_id: str, user: str, texts, start: int = T0, roles=None):
    messages = [{"role": (roles or ["user", "assistant"])[i % len(roles or ["user", "assistant"])],
                 "timestamp": start + i * 60_000, "content": t} for i, t in enumerate(texts)]
    return svc.add({"request_id": request_id, "user_id": user, "session_id": f"s-{request_id}", "messages": messages})


def _search(svc: AMLService, user: str, query: str, top_k: int = 100, options=None):
    body = {"query": query, "user_id": user, "top_k": top_k}
    if options is not None:
        body["options"] = options
    return svc.search(body)["data"]


@pytest.fixture
def svc(tmp_path):
    service = AMLService(_config(tmp_path))
    yield service
    service.pool.close_all()


# ----------------------------------------------------------------------------- contract


def test_add_echoes_ids_and_search_returns_contract_fields(svc):
    out = _add(svc, "eval:r:locomo:conv-0:chunk-0", "eval:r:locomo:conv-0",
               ["I adopted a beagle named Biscuit last week.", "That is wonderful, how is Biscuit settling in?"])
    assert out == {"success": True, "request_id": "eval:r:locomo:conv-0:chunk-0",
                   "user_id": "eval:r:locomo:conv-0", "session_id": "s-eval:r:locomo:conv-0:chunk-0"}
    data = _search(svc, "eval:r:locomo:conv-0", "What is the name of the dog?")
    assert len(data) == 1
    item = data[0]
    assert set(item) == {"id", "content", "score", "created_at"}
    assert item["id"].startswith("kib_") and isinstance(item["score"], float) and item["score"] > 0
    assert "user: I adopted a beagle named Biscuit last week." in item["content"]
    assert "[2024-01-01 (Mon) 00:00 UTC]" in item["content"]
    assert item["created_at"].endswith("Z")


def test_search_unknown_user_returns_empty_data(svc):
    assert svc.search({"query": "anything", "user_id": "nobody", "top_k": 100}) == {"data": []}


def test_ids_are_stable_and_scores_never_rise_down_the_list(svc):
    for n in range(6):
        _add(svc, f"chunk-{n}", "u", [f"note {n}: the garden needs water" + " water" * n, f"filler {n}"])
    first = _search(svc, "u", "water the garden")
    second = _search(svc, "u", "water the garden")
    assert [d["id"] for d in first] == [d["id"] for d in second]
    scores = [d["score"] for d in first]
    assert scores == sorted(scores, reverse=True)
    assert len({d["id"] for d in first}) == len(first)


def test_top_k_caps_the_number_of_memories(svc):
    for n in range(12):
        _add(svc, f"c{n}", "u", [f"marathon training log entry {n}"])
    assert len(_search(svc, "u", "marathon training", top_k=5)) == 5
    assert len(_search(svc, "u", "marathon training", top_k=100)) == 12


def test_options_take_part_in_retrieval(svc):
    _add(svc, "c0", "u", ["We booked the cabin near Lake Tahoe for July."])
    assert _search(svc, "u", "Where is the cabin?") != []
    assert _search(svc, "u", "Which answer?", options=["A. Tahoe", "B. Denver"]) != []


@pytest.mark.parametrize("body,status", [
    ({"user_id": "u", "session_id": "s", "messages": [{"role": "user", "content": "x"}]}, 422),
    ({"request_id": "r", "session_id": "s", "messages": [{"role": "user", "content": "x"}]}, 422),
    ({"request_id": "r", "user_id": "u", "messages": [{"role": "user", "content": "x"}]}, 422),
    ({"request_id": "r", "user_id": "u", "session_id": "s", "messages": []}, 422),
    ({"request_id": "r", "user_id": "u", "session_id": "s", "messages": ["text"]}, 422),
    ({"request_id": "r", "user_id": "u", "session_id": "s", "messages": [{"role": 3, "content": "x"}]}, 422),
    ({"request_id": "r", "user_id": "u", "session_id": "s",
      "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:,"}}]}]}, 422),
    ({"request_id": "r", "user_id": "u", "session_id": "s",
      "messages": [{"role": "user", "content": "x", "timestamp": "not a time"}]}, 422),
])
def test_add_rejects_contract_violations_with_4xx(svc, body, status):
    with pytest.raises(ContractError) as err:
        svc.add(body)
    assert err.value.status == status


@pytest.mark.parametrize("body", [
    {"user_id": "u", "top_k": 10},
    {"query": "", "user_id": "u", "top_k": 10},
    {"query": "q", "top_k": 10},
    {"query": "q", "user_id": "u", "top_k": 0},
    {"query": "q", "user_id": "u", "top_k": True},
    {"query": "q", "user_id": "u", "top_k": 10, "options": "A"},
])
def test_search_rejects_contract_violations_with_422(svc, body):
    with pytest.raises(ContractError) as err:
        svc.search(body)
    assert err.value.status == 422


def test_text_content_parts_and_timestamp_forms(svc):
    svc.add({"request_id": "r1", "user_id": "u", "session_id": "s", "messages": [
        {"role": "user", "content": [{"type": "text", "text": "violin lessons"}, {"type": "text", "text": "start Monday"}],
         "timestamp": 1_704_067_200},  # seconds
        {"role": "assistant", "content": "noted the violin plan", "timestamp": "2024-01-02T10:00:00Z"},
        {"role": "user", "content": "no timestamp on this violin line"},
    ]})
    data = _search(svc, "u", "violin")
    assert len(data) == 1
    content = data[0]["content"]
    assert "user: violin lessons\nstart Monday" in content
    assert "[2024-01-01 (Mon) 00:00 UTC]" in content and "[2024-01-02 (Tue) 10:00 UTC]" in content


# ----------------------------------------------------------------------------- write semantics


def test_retried_request_is_stored_once(svc):
    for _ in range(3):
        out = _add(svc, "same-request", "u", ["the quokka photo from Rottnest"])
        assert out["success"] is True
    data = _search(svc, "u", "quokka")
    assert len(data) == 1 and data[0]["content"].count("quokka") == 1


def test_failed_request_leaves_nothing_and_retry_stores_it_whole(svc, monkeypatch):
    real_put = SQLiteMemoryVault.put
    calls = {"n": 0}

    def flaky_put(self, *args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 3:
            raise OSError("disk hiccup")
        return real_put(self, *args, **kwargs)

    monkeypatch.setattr(SQLiteMemoryVault, "put", flaky_put)
    texts = [f"atomic line {i} about telescopes" for i in range(5)]
    with pytest.raises(OSError):
        _add(svc, "req-atomic", "u", texts)
    monkeypatch.setattr(SQLiteMemoryVault, "put", real_put)
    assert _search(svc, "u", "telescopes") == []
    _add(svc, "req-atomic", "u", texts)
    data = _search(svc, "u", "telescopes")
    assert len(data) == 1 and all(t in data[0]["content"] for t in texts)


def test_users_are_isolated(svc):
    _add(svc, "a1", "alice", ["alice keeps her passport in the blue drawer"])
    _add(svc, "b1", "bob", ["bob prefers the window seat"])
    assert any("passport" in d["content"] for d in _search(svc, "alice", "passport blue drawer"))
    assert all("passport" not in d["content"] for d in _search(svc, "bob", "passport blue drawer"))
    assert all("window seat" not in d["content"] for d in _search(svc, "alice", "window seat"))
    assert len({p.name for p in Path(svc.config.data_dir).glob("*.kib")}) == 2


def test_hits_are_grouped_by_request_with_previous_message_as_context(svc):
    _add(svc, "c0", "u", ["We talked about the weather.", "Then I mentioned the saxophone recital.",
                          "Unrelated chatter here.", "More unrelated chatter.", "The saxophone recital is on Friday."])
    data = _search(svc, "u", "saxophone recital")
    assert len(data) == 1
    lines = data[0]["content"].splitlines()
    body = [ln for ln in lines if not ln.startswith("[")]
    assert body == ["user: We talked about the weather.", "assistant: Then I mentioned the saxophone recital.",
                    aml_adapter.GAP, "assistant: More unrelated chatter.", "user: The saxophone recital is on Friday."]


def test_vaults_are_encrypted_at_rest(svc):
    _add(svc, "c0", "u", ["plaintext canary zebra-41"])
    (path,) = Path(svc.config.data_dir).glob("*.kib")
    svc.pool.close_all()
    raw = path.read_bytes()
    assert not raw.startswith(b"SQLite format 3") and b"zebra-41" not in raw


def test_retention_purges_idle_vaults_only(svc):
    _add(svc, "old", "old-user", ["stale memory about kites"])
    _add(svc, "new", "new-user", ["fresh memory about kites"])
    old_path = svc.pool.path_for("old-user")
    past = time.time() - 40 * 86400
    for suffix in ("", "-wal", "-shm"):
        f = Path(f"{old_path}{suffix}")
        if f.exists():
            os.utime(f, (past, past))
    assert svc.pool.purge_idle(28 * 86400) == 1
    assert not old_path.exists()
    assert _search(svc, "old-user", "kites") == []
    assert _search(svc, "new-user", "kites") != []


def test_lru_eviction_keeps_data_searchable(tmp_path):
    service = AMLService(_config(tmp_path, max_open_vaults=2))
    try:
        for n in range(4):
            _add(service, f"r{n}", f"user-{n}", [f"user {n} likes origami cranes"])
        assert service.pool.open_count() <= 2
        for n in range(4):
            assert _search(service, f"user-{n}", "origami cranes") != []
    finally:
        service.pool.close_all()


def test_concurrent_adds_and_searches(svc):
    errors = []

    def worker(w):
        try:
            for j in range(15):
                _add(svc, f"w{w}-r{j}", f"user-{w % 3}", [f"worker {w} item {j} pelican report"])
                _search(svc, f"user-{w % 3}", "pelican report", top_k=10)
        except Exception as exc:  # pragma: no cover - failure detail
            errors.append(repr(exc))

    threads = [threading.Thread(target=worker, args=(w,)) for w in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    total = sum(len(_search(svc, f"user-{u}", "pelican report", top_k=1000)) for u in range(3))
    assert total == 6 * 15


# ----------------------------------------------------------------------------- HTTP


@pytest.fixture
def http_server(tmp_path):
    started = threading.Event()
    holder = {}

    def ready(server):
        holder["server"] = server
        started.set()

    config = _config(tmp_path, max_inflight=4, retention_days=0)
    config.max_body_bytes = 64 * 1024
    thread = threading.Thread(target=run_server, args=(config,), kwargs={"host": "127.0.0.1", "port": 0, "ready": ready},
                              daemon=True)
    thread.start()
    assert started.wait(10)
    server = holder["server"]
    yield server
    server.shutdown()
    thread.join(10)


def test_server_starts_without_a_reverse_dns_lookup(tmp_path, monkeypatch):
    """HTTPServer.server_bind calls socket.getfqdn(host); on macOS runners that lookup stalled startup for 35 s."""
    import socket

    def no_lookup(*args, **kwargs):
        raise AssertionError("server start must not do a reverse DNS lookup")

    monkeypatch.setattr(socket, "getfqdn", no_lookup)
    server = aml_adapter.AMLServer(("127.0.0.1", 0), _config(tmp_path))
    try:
        assert server.server_port == server.server_address[1] > 0
        assert server.server_name == "127.0.0.1"
    finally:
        server.server_close()
        server.service.pool.close_all()


def _call(server, method, path, body=None, headers=None, raw=None):
    conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
    try:
        payload = raw if raw is not None else (None if body is None else json.dumps(body).encode())
        hdrs = {"Content-Type": "application/json", **(headers or {})}
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, dict(resp.getheaders()), (json.loads(data) if data else {})
    finally:
        conn.close()


AUTH = {"Authorization": f"Token {KEY}"}
ADD = {"request_id": "h1", "user_id": "hu", "session_id": "hs",
       "messages": [{"role": "user", "timestamp": T0, "content": "the hummingbird feeder is on the porch"}]}
SEARCH = {"query": "Where is the hummingbird feeder?", "user_id": "hu", "top_k": 100}


def test_health_needs_no_auth(http_server):
    for path in ("/", "/health", "/v1/health"):
        status, _, body = _call(http_server, "GET", path)
        assert status == 200 and body["status"] == "ok" and body["adapter"] == aml_adapter.ADAPTER_REVISION
    assert _call(http_server, "HEAD", "/health")[0] == 200
    assert _call(http_server, "GET", "/nope")[0] == 404


def test_auth_schemes_and_failures(http_server):
    assert _call(http_server, "POST", "/v1/memories/add", ADD)[0] == 401
    assert _call(http_server, "POST", "/v1/memories/add", ADD, {"Authorization": "Token wrong"})[0] == 401
    assert _call(http_server, "POST", "/v1/memories/add", ADD, {"Authorization": f"Basic {KEY}"})[0] == 401
    for headers in (AUTH, {"Authorization": f"Bearer {KEY}"}, {"X-Api-Key": KEY}):
        status, _, body = _call(http_server, "POST", "/v1/memories/add", ADD, headers)
        assert status == 200 and body["success"] is True and body["request_id"] == "h1"


def test_add_then_search_over_http_and_aliases(http_server):
    assert _call(http_server, "POST", "/add", ADD, AUTH)[0] == 200
    for path in ("/v1/memories/search", "/search", "/v1/memories/search/"):
        status, headers, body = _call(http_server, "POST", path, SEARCH, AUTH)
        assert status == 200 and len(body["data"]) == 1
        assert "hummingbird" in body["data"][0]["content"]
        assert headers["Content-Type"].startswith("application/json")
    assert _call(http_server, "POST", "/v1/memories/nope", SEARCH, AUTH)[0] == 404


def test_bad_bodies_get_clear_4xx(http_server):
    assert _call(http_server, "POST", "/v1/memories/add", raw=b"{not json", headers=AUTH)[0] == 400
    assert _call(http_server, "POST", "/v1/memories/add", raw=b"[1,2]", headers=AUTH)[0] == 422
    status, _, body = _call(http_server, "POST", "/v1/memories/search", {"user_id": "hu", "top_k": 5}, AUTH)
    assert status == 422 and "query" in body["error"]
    big = {"request_id": "big", "user_id": "hu", "session_id": "s",
           "messages": [{"role": "user", "content": "x" * 70_000}]}
    assert _call(http_server, "POST", "/v1/memories/add", big, AUTH)[0] == 413


def test_a_refused_body_is_read_and_dropped_so_the_connection_closes_cleanly(http_server):
    """The 413 goes out before the body is read. Closing then, with the body still arriving, makes the
    kernel reset the connection, and a client still sending never reads the reply; the handler drains
    the declared body first (this raced on macOS runners)."""
    body = json.dumps({"request_id": "big2", "user_id": "hu", "session_id": "s",
                       "messages": [{"role": "user", "content": "x" * 70_000}]}).encode()
    head = ("POST /v1/memories/add HTTP/1.1\r\nHost: test\r\nContent-Type: application/json\r\n"
            + "".join(f"{name}: {value}\r\n" for name, value in AUTH.items())
            + f"Content-Length: {len(body)}\r\n\r\n").encode()
    with socket.create_connection(("127.0.0.1", http_server.server_address[1]), timeout=10) as conn:
        # Part of the body goes with the headers, as http.client sends it: the server decides on the
        # headers alone, so these bytes are still unread when it replies.
        conn.sendall(head + body[:32_768])
        reply = b""
        while b"\r\n\r\n" not in reply:
            reply += conn.recv(4096)
        assert reply.startswith(b"HTTP/1.1 413")
        time.sleep(0.2)  # without the drain the server has closed with data unread, which resets
        conn.sendall(body[32_768:])
        while chunk := conn.recv(65536):  # a clean close ends with b""; a reset raises here
            reply += chunk
    assert b"exceeds" in reply


def test_chunked_request_body(http_server):
    conn = http.client.HTTPConnection("127.0.0.1", http_server.server_address[1], timeout=10)
    try:
        payload = json.dumps(ADD).encode()
        conn.request("POST", "/v1/memories/add", body=iter([payload[:20], payload[20:]]),
                     headers={**AUTH, "Content-Type": "application/json"}, encode_chunked=True)
        resp = conn.getresponse()
        assert resp.status == 200 and json.loads(resp.read())["success"] is True
    finally:
        conn.close()


def test_keep_alive_serves_several_requests_on_one_connection(http_server):
    conn = http.client.HTTPConnection("127.0.0.1", http_server.server_address[1], timeout=10)
    try:
        for body, path in ((ADD, "/v1/memories/add"), (SEARCH, "/v1/memories/search"), (SEARCH, "/v1/memories/search")):
            conn.request("POST", path, body=json.dumps(body).encode(), headers={**AUTH, "Content-Type": "application/json"})
            resp = conn.getresponse()
            assert resp.status == 200
            resp.read()
    finally:
        conn.close()


def test_over_capacity_gets_429_with_retry_after(http_server):
    sem = http_server.inflight
    taken = 0
    while sem.acquire(blocking=False):
        taken += 1
    try:
        status, headers, _ = _call(http_server, "POST", "/v1/memories/search", SEARCH, AUTH)
        assert status == 429 and int(headers["Retry-After"]) >= 1
    finally:
        for _ in range(taken):
            sem.release()
    assert _call(http_server, "POST", "/v1/memories/search", SEARCH, AUTH)[0] == 200


# ----------------------------------------------------------------------------- CLI


def test_cli_help_and_missing_key(tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("KIBISIS_AML_KEY", "KIBISIS_PASSPHRASE"))}
    env["PYTHONPATH"] = os.pathsep.join(p for p in sys.path if p)  # CI runs from src/ without installing
    help_run = subprocess.run([sys.executable, "-m", "kibisis", "aml-serve", "--help"], capture_output=True, text=True,
                              env=env, timeout=60)
    assert help_run.returncode == 0 and "--data-dir" in help_run.stdout
    no_key = subprocess.run([sys.executable, "-m", "kibisis", "aml-serve", "--data-dir", str(tmp_path)],
                            capture_output=True, text=True, env=env, timeout=60)
    assert no_key.returncode == 2 and "Memory System Key" in no_key.stderr
    no_pass = subprocess.run([sys.executable, "-m", "kibisis", "aml-serve", "--data-dir", str(tmp_path)],
                             capture_output=True, text=True, env={**env, "KIBISIS_AML_KEY_SHA256": key_digest(KEY)},
                             timeout=60)
    assert no_pass.returncode == 2 and "vault key" in no_pass.stderr


def test_cli_runs_under_a_uid_without_a_passwd_entry(monkeypatch):
    """`docker run --user <uid>` has no passwd entry; building the CLI parser must not need one."""
    import getpass

    from kibisis import __main__ as cli
    from kibisis.config import login_name

    def no_passwd_entry():
        raise KeyError("getpwuid(): uid not found: 1002")

    monkeypatch.setattr(getpass, "getuser", no_passwd_entry)
    assert login_name() == f"uid-{os.getuid()}"
    with pytest.raises(SystemExit) as done:
        cli.main(["aml-serve", "--help"])
    assert done.value.code == 0


def test_cli_binds_loopback_unless_given_a_host(monkeypatch, tmp_path):
    """A server started without --host must not listen on every interface."""
    import inspect

    from kibisis import __main__ as cli

    bound = []
    monkeypatch.setattr(aml_adapter, "run_server", lambda config, host, port: bound.append((host, port)))
    monkeypatch.setenv("KIBISIS_AML_KEY_SHA256", key_digest(KEY))
    monkeypatch.setenv("ARGUS_LEDGER_PATH", "")
    assert cli.main(["aml-serve", "--plaintext", "--data-dir", str(tmp_path)]) == 0
    assert cli.main(["aml-serve", "--plaintext", "--data-dir", str(tmp_path), "--host", "0.0.0.0"]) == 0
    assert bound == [("127.0.0.1", 8080), ("0.0.0.0", 8080)]
    assert inspect.signature(run_server).parameters["host"].default == "127.0.0.1"


def test_config_rejects_a_raw_key_in_place_of_its_digest(tmp_path):
    with pytest.raises(ValueError):
        AMLConfig(data_dir=str(tmp_path), key_sha256=KEY)


def test_config_rejects_invalid_fill_tokens(tmp_path):
    with pytest.raises(ValueError):
        _config(tmp_path, fill_tokens=-1)
    with pytest.raises(ValueError):
        _config(tmp_path, fill_tokens=True)


# ----------------------------------------------------------------------------- opt-in retrieval options


def test_resolve_dates_annotates_relative_expressions_without_mutating_vault(tmp_path):
    # 2023-05-11T12:00:00Z (Thu)
    anchor_ms = 1_683_806_400_000
    service = AMLService(_config(tmp_path, resolve_dates=True))
    try:
        _add(service, "r1", "u", [
            "I adopted a beagle yesterday and visited my sister last weekend.",
            "We moved here two years ago and plan to hike last Saturday's trail.",
        ], start=anchor_ms)
        data = _search(service, "u", "beagle")
        assert len(data) == 1
        content = data[0]["content"]
        assert "yesterday [10 May 2023]" in content
        assert "last weekend [6-7 May 2023]" in content
        # Stored content stays untouched; a baseline reader sees raw text.
        baseline = AMLService(_config(tmp_path, resolve_dates=False))
        try:
            raw = _search(baseline, "u", "beagle")[0]["content"]
            assert "yesterday [10 May 2023]" not in raw
            assert "I adopted a beagle yesterday" in raw
        finally:
            baseline.pool.close_all()
    finally:
        service.pool.close_all()


def test_resolve_dates_is_idempotent_and_safe_without_timestamps(tmp_path):
    from kibisis._dates import resolve_relative_dates
    import datetime as dt

    once = resolve_relative_dates("We met yesterday and again last month.", dt.date(2023, 5, 11))
    assert once == "We met yesterday [10 May 2023] and again last month [April 2023]."
    assert resolve_relative_dates(once, dt.date(2023, 5, 11)) == once
    # Extreme dates do not raise.
    assert resolve_relative_dates("100 years ago and 500 years from now", dt.date(1, 1, 1))
    assert resolve_relative_dates("100 years from now", dt.date(9999, 12, 31))

    service = AMLService(_config(tmp_path, resolve_dates=True))
    try:
        service.add({"request_id": "nt", "user_id": "u", "session_id": "s",
                     "messages": [{"role": "user", "content": "visited yesterday with no timestamp"}]})
        data = _search(service, "u", "visited")
        assert len(data) == 1 and "visited yesterday with no timestamp" in data[0]["content"]
    finally:
        service.pool.close_all()


def test_word_forms_matches_inflections_when_enabled(tmp_path):
    off = AMLService(_config(tmp_path, word_forms=False))
    try:
        _add(off, "r1", "u", ["She was adopting three rescue greyhounds."])
        assert _search(off, "u", "adopted") == []
    finally:
        off.pool.close_all()

    on = AMLService(_config(tmp_path, word_forms=True))
    try:
        data = _search(on, "u", "adopted")
        assert len(data) == 1 and "adopting" in data[0]["content"]
    finally:
        on.pool.close_all()


def test_fill_tokens_expands_matched_chunks_and_backfills_unmatched_chunks(tmp_path):
    service = AMLService(_config(tmp_path, fill_tokens=10_000))
    try:
        _add(service, "c0", "u", [
            "Opening weather chatter.",
            "Middle note about the saxophone recital.",
            "Unrelated closing note about dinner.",
        ])
        _add(service, "c1", "u", ["First background chunk with no query overlap."])
        _add(service, "c2", "u", ["Second background chunk with no query overlap."])

        data = _search(service, "u", "saxophone recital", top_k=10)
        assert len(data) == 3
        # Matched chunk comes first and is expanded without GAP markers.
        assert "saxophone recital" in data[0]["content"]
        assert "Unrelated closing note about dinner." in data[0]["content"]
        assert aml_adapter.GAP not in data[0]["content"]
        # Backfilled chunks follow with positive non-increasing scores and unique ids.
        assert "First background chunk" in data[1]["content"]
        assert "Second background chunk" in data[2]["content"]
        scores = [d["score"] for d in data]
        assert all(s > 0 for s in scores)
        assert scores == sorted(scores, reverse=True)
        assert len({d["id"] for d in data}) == 3
    finally:
        service.pool.close_all()


def test_fill_tokens_respects_budget_and_never_displaces_pass1_hits(tmp_path):
    # Tiny budget: Pass 1 returns both matched chunks; Pass 2 must not overflow budget or drop Pass 1 hits.
    service = AMLService(_config(tmp_path, fill_tokens=30))
    try:
        _add(service, "c0", "u", [
            "x " * 200,
            "unique keyword alpha",
            "y " * 200,
        ])
        _add(service, "c1", "u", ["unique keyword beta"])
        data = _search(service, "u", "unique keyword", top_k=10)
        assert len(data) == 2
        joined = "\n".join(d["content"] for d in data)
        assert "unique keyword alpha" in joined and "unique keyword beta" in joined
        # c0 was not expanded to include the huge trailing line because delta exceeded fill_tokens.
        assert "y y y y" not in joined
    finally:
        service.pool.close_all()


def test_fill_tokens_backfills_even_when_bm25_has_zero_hits(tmp_path):
    service = AMLService(_config(tmp_path, fill_tokens=5_000))
    try:
        _add(service, "c0", "u", ["She prefers peppermint tea in winter."])
        _add(service, "c1", "u", ["He runs ten miles every Sunday."])
        data = _search(service, "u", "completely unrelated xylophone query", top_k=1)
        assert len(data) == 1
        assert data[0]["score"] > 0
        all_data = _search(service, "u", "completely unrelated xylophone query", top_k=10)
        assert len(all_data) == 2
        assert all(d["score"] > 0 for d in all_data)
    finally:
        service.pool.close_all()


def test_cli_wires_opt_in_retrieval_flags(monkeypatch, tmp_path):
    from kibisis import __main__ as cli

    seen = []
    monkeypatch.setattr(aml_adapter, "run_server", lambda config, host, port: seen.append(config))
    monkeypatch.setenv("KIBISIS_AML_KEY_SHA256", key_digest(KEY))
    monkeypatch.setenv("ARGUS_LEDGER_PATH", "")
    rc = cli.main([
        "aml-serve", "--plaintext", "--data-dir", str(tmp_path),
        "--word-forms", "--resolve-dates", "--fill-tokens", "115000",
    ])
    assert rc == 0 and len(seen) == 1
    cfg = seen[0]
    assert cfg.word_forms is True and cfg.resolve_dates is True and cfg.fill_tokens == 115000
