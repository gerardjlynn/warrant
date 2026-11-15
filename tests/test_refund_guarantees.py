"""What the order system guarantees whatever authority is held: no refund past
what was paid, and one intended refund (one idempotency key) paid at most once.
A grant-wide budget is a separate guarantee and belongs to the policy engine;
it is not built yet."""

import copy

import pytest

from server import core, orders
from tests.test_tool_pipeline import ALL_PASS, Recorder


@pytest.fixture(autouse=True)
def fresh_store(monkeypatch):
    monkeypatch.setattr(orders, "ORDERS", copy.deepcopy(orders.ORDERS))
    monkeypatch.setattr(orders, "REFUNDS", [])
    monkeypatch.setattr(orders, "BY_KEY", {})


def test_refunds_can_add_up_to_the_order_total_and_no_further():
    orders.issue_refund("1042", 4000)          # order 1042 is $120
    orders.issue_refund("1042", 8000)          # exactly the total: fine
    with pytest.raises(orders.RefundRefused) as e:
        orders.issue_refund("1042", 1)
    assert e.value.reason == "exceeds_order_total"
    assert orders.ORDERS["1042"]["refunded_cents"] == 12000


def test_the_same_key_pays_once_and_returns_the_first_refund():
    """The restart of 14 November: the queue started over and T-101 came round
    again. With its ticket id as the key, asking again pays nothing more."""
    first = orders.issue_refund("1042", 4000, idempotency_key="T-101")
    again = orders.issue_refund("1042", 4000, idempotency_key="T-101")
    assert again["refund_id"] == first["refund_id"]
    assert again["replayed"] is True
    assert orders.ORDERS["1042"]["refunded_cents"] == 4000
    assert len(orders.REFUNDS) == 1


def test_a_key_reused_for_a_different_refund_is_refused():
    orders.issue_refund("1042", 4000, idempotency_key="T-101")
    with pytest.raises(orders.RefundRefused) as e:
        orders.issue_refund("1042", 5000, idempotency_key="T-101")
    assert e.value.reason == "idempotency_key_reused"
    with pytest.raises(orders.RefundRefused):
        orders.issue_refund("1043", 4000, idempotency_key="T-101")


def test_without_a_key_two_refunds_are_two_refunds():
    """The key is the caller's statement that these are the same refund; with
    none, the order total is the only limit."""
    orders.issue_refund("1042", 4000)
    orders.issue_refund("1042", 4000)
    assert orders.ORDERS["1042"]["refunded_cents"] == 8000


def test_a_refusal_by_the_order_is_audited_after_the_allow(monkeypatch):
    rec = Recorder(monkeypatch)

    def refuse(order_id, amount_cents, idempotency_key=None):
        raise orders.RefundRefused("exceeds_order_total")
    monkeypatch.setattr(core.orders, "issue_refund", refuse)

    with pytest.raises(core.ToolDenied) as e:
        core.issue_refund("Bearer t", order_id="1042", amount_cents=99_999,
                          idempotency_key="T-9")
    assert (e.value.status, e.value.reason) == (409, "exceeds_order_total")
    decisions = [ev["decision"] for ev in rec.events]
    assert decisions == ["allow", "refused"]
    refused = rec.events[-1]
    assert refused["refused_by"] == "order_system"
    assert refused["idempotency_key"] == "T-9"


def test_authority_is_checked_before_a_replay(monkeypatch):
    """A withdrawn agent repeating a refund it made earlier is told its
    authority is gone; the order system is never asked."""
    rec = Recorder(monkeypatch, checks={**ALL_PASS, "delegation_active": False})
    with pytest.raises(core.ToolDenied) as e:
        core.issue_refund("Bearer t", order_id="1042", amount_cents=4000,
                          idempotency_key="T-101")
    assert e.value.reason == "delegation_revoked"
    assert rec.store_writes == []


def test_a_replay_is_audited_as_moving_no_money(monkeypatch):
    """The second run of 14 November: T-101 asked again with its key. The
    order system paid nothing; the log must say so, not show a second
    refund."""
    rec = Recorder(monkeypatch)
    monkeypatch.setattr(core.orders, "issue_refund",
                        lambda order_id, amount_cents, idempotency_key=None:
                        {"refund_id": "rf_0001", "order_id": order_id,
                         "amount_cents": amount_cents,
                         "idempotency_key": idempotency_key, "replayed": True})
    out = core.issue_refund("Bearer t", order_id="1042", amount_cents=4000,
                            idempotency_key="T-101")
    assert out["replayed"] is True
    assert [ev["decision"] for ev in rec.events] == ["allow", "replayed"]
    allow, replay = rec.events
    assert allow["idempotency_key"] == "T-101"
    assert replay["refund_id"] == "rf_0001"
    assert replay["replayed_by"] == "order_system"
    assert replay["request_id"] == allow["request_id"]


def test_a_first_refund_is_one_allow_carrying_its_key(monkeypatch):
    rec = Recorder(monkeypatch)
    core.issue_refund("Bearer t", order_id="1042", amount_cents=4000,
                      idempotency_key="T-101")
    assert [ev["decision"] for ev in rec.events] == ["allow"]
    assert rec.events[0]["idempotency_key"] == "T-101"


def test_a_hold_pays_nothing_and_records_why(monkeypatch):
    rec = Recorder(monkeypatch)
    monkeypatch.setattr(orders, "HOLDS", [])
    out = core.hold_for_review("Bearer t", order_id="1044", ticket_id="T-105",
                               reason="Record shows one charge; check the card.")
    assert out["status"] == "held_for_review"
    assert rec.store_writes == []
    (ev,) = rec.events
    assert (ev["action"], ev["decision"]) == ("hold_for_review", "allow")
    assert ev["required_scope"] == "orders:read"
    assert ev["ticket_id"] == "T-105"
    assert ev["hold_reason"].startswith("Record shows one charge")
    # Holding is a call under the grant, but never a refund: no cap applies.
    assert rec.batch_checks[0]["amount_cents"] is None


def test_a_withdrawn_agent_cannot_leave_holds(monkeypatch):
    Recorder(monkeypatch, checks={**ALL_PASS, "delegation_active": False})
    monkeypatch.setattr(orders, "HOLDS", [])
    with pytest.raises(core.ToolDenied) as e:
        core.hold_for_review("Bearer t", order_id="1044", ticket_id="T-105",
                             reason="unsure")
    assert e.value.reason == "delegation_revoked"
    assert orders.HOLDS == []


def test_a_hold_needs_a_reason(monkeypatch):
    rec = Recorder(monkeypatch)
    with pytest.raises(core.ToolDenied) as e:
        core.hold_for_review("Bearer t", order_id="1044", ticket_id="T-105",
                             reason="  ")
    assert e.value.reason == "hold_needs_a_reason"
    assert rec.batch_checks == []
