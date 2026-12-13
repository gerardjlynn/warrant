"""The agent console's queue and event stream -- the parts that run without a
model. The agent loop itself needs Claude and a running stack, and is exercised
by hand (`make console`)."""

import asyncio

from agent import console


def run(coro):
    return asyncio.run(coro)


def make_queue(pace=0.0, n=3):
    events = console.Events()
    tickets = [{"id": f"T-{i}", "order_id": str(i), "text": "..."}
               for i in range(n)]
    return console.TicketQueue(tickets, events, pace=pace), events


def test_the_queue_hands_out_tickets_in_order_then_says_empty():
    q, _ = make_queue()

    async def drain():
        return [await q.take() for _ in range(4)]

    got = run(drain())
    assert [t["id"] for t in got[:3]] == ["T-0", "T-1", "T-2"]
    assert got[3] is None


def test_each_ticket_is_announced_and_paced():
    q, events = make_queue(pace=0.01, n=1)
    run(q.take())
    kinds = [e["kind"] for e in events.items]
    assert kinds == ["waiting", "ticket"]
    assert events.items[0]["seconds"] == 0.01
    # The ticket's own id must not clobber the event's sequence number, which
    # is what a reconnecting page replays from.
    assert [e["id"] for e in events.items] == [0, 1]
    assert events.items[1]["ticket"] == "T-0"


def test_a_withdrawal_closes_the_queue_and_puts_the_ticket_back():
    """The prompt tells the agent to stop on delegation_revoked; the queue does
    not rely on it. Once closed it hands out nothing, and the ticket the agent
    was on -- never resolved -- is first when the run resumes."""
    q, _ = make_queue()

    async def scenario():
        await q.take()                 # T-0, done
        await q.take()                 # T-1, authority withdrawn during it
        q.closed = True
        refused = await q.take()
        q.requeue_current()
        resumed = await q.take()
        return refused, resumed

    refused, resumed = run(scenario())
    assert refused is None
    assert resumed["id"] == "T-1"
    assert q.remaining == ["T-2"]


def test_start_again_resets_the_queue():
    q, _ = make_queue()
    run(q.take())
    q.closed = True
    q.reset()
    assert (q.next_index, q.current, q.closed) == (0, None, False)


def test_a_late_page_replays_every_event_in_order():
    events = console.Events()

    async def scenario():
        for i in range(3):
            await events.emit("note", text=str(i))
        got = []
        async for item in events.since(1):
            got.append(item)
            if len(got) == 2:
                break
        return got

    assert [e["text"] for e in run(scenario())] == ["1", "2"]


def test_denials_are_read_off_the_tool_servers_structured_result():
    assert console.decision_of('{"denied": true, "reason": "delegation_revoked"}') \
        == ("deny", "delegation_revoked")
    assert console.decision_of('{"refund_id": "rf_0001"}') == ("allow", None)
    assert console.decision_of("not json") == ("allow", None)


def test_every_model_caches_but_only_opus_and_sonnet_ask_for_fallback():
    """Haiku 5.5 has no server-side fallback, so asking for one there would
    fail the request; caching is wanted on all of them."""
    for model in ("claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"):
        opts = console.request_options(model)
        assert opts["cache_control"] == {"type": "ephemeral"}
        assert ("fallbacks" in opts) == (model != "claude-haiku-5-5")


class FakeUsage:
    def __init__(self, i, o, r=0, w=0):
        self.input_tokens, self.output_tokens = i, o
        self.cache_read_input_tokens, self.cache_creation_input_tokens = r, w


def test_the_tally_adds_up_a_run_and_prices_it():
    t = console.UsageTally()
    t.add(FakeUsage(1_000_000, 0, w=1_000_000))   # first call writes the cache
    t.add(FakeUsage(0, 1_000_000, r=1_000_000))   # later ones read it
    assert t.calls == 2
    # Opus 5.5: 1M in ($4) + 1M cache write ($5) + 1M cache read ($0.20)
    # + 1M out ($20)
    assert round(t.cost("claude-opus-5-5"), 2) == 29.20
    assert "2 calls" in t.summary("claude-opus-5-5")


def test_a_model_without_a_listed_price_says_so_rather_than_guessing():
    t = console.UsageTally()
    t.add(FakeUsage(10, 10))
    assert t.cost("some-other-model") is None
    assert "no price listed" in t.summary("some-other-model")


def test_a_run_costing_a_fraction_of_a_cent_is_not_shown_as_zero():
    t = console.UsageTally()
    t.add(FakeUsage(38, 1_872, r=39_653, w=3_500))   # the 14 Nov Haiku run
    assert "about $0.0018" in t.summary("claude-haiku-5-5")


# ---------------- what a newcomer needs before and after Start ----------------

import requests  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


def env_file(tmp_path, text="KC_URL=http://localhost:8080\nDELEGATION_ID=dlg-123-2\n"):
    path = tmp_path / ".env.generated"
    path.write_text(text)
    return path


def test_a_stack_that_was_never_bootstrapped_is_named_before_start(tmp_path):
    problem = console.preflight(tmp_path / "missing", port_open=lambda h, p: True)
    assert "make bootstrap" in problem


def test_a_stack_that_is_down_is_named_before_start(tmp_path):
    asked = []

    def closed(host, port):
        asked.append((host, port))
        return False

    problem = console.preflight(env_file(tmp_path), port_open=closed)
    assert "make bootstrap" in problem and "Keycloak" in problem
    assert asked == [("localhost", 8080)]
    assert console.preflight(env_file(tmp_path),
                             port_open=lambda h, p: True) is None


def test_a_connection_failure_says_what_to_run_not_what_was_raised():
    raw = requests.ConnectionError(
        "HTTPConnectionPool(host='localhost', port=8080): Max retries exceeded")
    said = console.explain(raw)
    assert "make bootstrap" in said
    assert "HTTPConnectionPool" not in said


def test_a_stale_bootstrap_is_told_apart_from_a_stack_that_is_down():
    response = requests.Response()
    response.status_code = 401
    said = console.explain(requests.HTTPError("401 Client Error",
                                              response=response))
    assert "401" in said and "make bootstrap" in said


def test_an_error_nobody_anticipated_is_still_shown_as_it_is():
    assert console.explain(ValueError("odd")) == "ValueError: odd"


def failing_console(error):
    c = console.Console(pace=0)

    async def loop(resume):
        raise error

    c._agent_loop = loop

    async def scenario():
        await c.start(resume=False)
        await c.task
        return c

    return run(scenario())


def test_a_run_that_cannot_reach_the_stack_stops_with_the_remedy():
    c = failing_console(requests.ConnectionError("refused"))
    errors = [e["message"] for e in c.events.items if e["kind"] == "error"]
    assert len(errors) == 1 and "make bootstrap" in errors[0]
    assert c.status == "stopped"


def test_a_tool_server_that_will_not_start_stops_the_run_not_the_console():
    """run_demo.ensure_server gives up with sys.exit, which is not an
    Exception: uncaught, it would take the console process down with it."""
    c = failing_console(SystemExit("could not start MCP tool server on :8091"))
    errors = [e["message"] for e in c.events.items if e["kind"] == "error"]
    assert errors == ["could not start MCP tool server on :8091"]
    assert c.status == "stopped"


def test_the_page_says_what_the_agent_may_do_above_what_it_is_doing():
    page = console.PAGE
    assert page.index('id="authority"') < page.index('id="log"')
    assert page.index('id="grant-link"') < page.index('id="log"')
    assert "$500" in page


def test_the_page_is_told_the_seed_grant_and_any_unmet_prerequisite(
        tmp_path, monkeypatch):
    monkeypatch.setattr(console, "ENV_FILE", env_file(tmp_path))
    monkeypatch.setattr(console, "_port_open", lambda h, p: False)
    state = TestClient(console.app).get("/state").json()
    assert state["grant_url"].endswith("/surface/grants/dlg-123-2")
    assert "make bootstrap" in state["problem"]


def test_without_a_bootstrap_the_grant_link_is_the_grant_list(tmp_path,
                                                             monkeypatch):
    monkeypatch.setattr(console, "ENV_FILE", tmp_path / "missing")
    state = TestClient(console.app).get("/state").json()
    assert state["grant_url"].endswith("/surface")


def test_a_run_that_has_just_stopped_is_looked_at_again(tmp_path, monkeypatch):
    """The page asks again when it sees the run stop, and that event is sent
    from inside the task: the task is not yet done when the question arrives."""
    class StillWindingUp:
        def done(self):
            return False

    monkeypatch.setattr(console, "ENV_FILE", env_file(tmp_path))
    monkeypatch.setattr(console, "_port_open", lambda h, p: False)
    monkeypatch.setattr(console.console, "task", StillWindingUp())
    monkeypatch.setattr(console.console, "status", "stopped")
    assert "make bootstrap" in TestClient(console.app).get("/state").json()["problem"]
    monkeypatch.setattr(console.console, "status", "running")
    assert TestClient(console.app).get("/state").json()["problem"] is None
