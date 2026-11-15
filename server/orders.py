"""Fake order store. rep-alice is assigned to acme; globex is not hers."""

ORDERS = {
    "1042": {"order_id": "1042", "account_id": "acme", "total_cents": 12000,
             "refunded_cents": 0, "status": "shipped"},
    "2077": {"order_id": "2077", "account_id": "acme", "total_cents": 95000,
             "refunded_cents": 0, "status": "shipped"},
    # The agent console's ticket queue works these as well.
    "1043": {"order_id": "1043", "account_id": "acme", "total_cents": 6000,
             "refunded_cents": 0, "status": "delivered late"},
    "1044": {"order_id": "1044", "account_id": "acme", "total_cents": 12000,
             "refunded_cents": 0, "status": "shipped"},
    "1045": {"order_id": "1045", "account_id": "acme", "total_cents": 8000,
             "refunded_cents": 0, "status": "shipped"},
    "3001": {"order_id": "3001", "account_id": "globex", "total_cents": 30000,
             "refunded_cents": 0, "status": "shipped"},
}

REFUNDS = []
# Tickets the agent handed to a person instead of deciding.
HOLDS: list[dict] = []
# idempotency key -> the refund it produced. A key names one intended refund
# (the console uses the ticket id), so asking again returns that refund.
BY_KEY: dict[str, dict] = {}


class RefundRefused(Exception):
    """The order itself rules the refund out, whatever authority is held.
    These are facts about the order, not decisions about the caller, so they
    live here rather than in the policy engine."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def issue_refund(order_id: str, amount_cents: int,
                 idempotency_key: str | None = None) -> dict:
    if idempotency_key is not None and idempotency_key in BY_KEY:
        earlier = BY_KEY[idempotency_key]
        if (earlier["order_id"], earlier["amount_cents"]) != (order_id, amount_cents):
            # Same key, different refund: a mistake, not a retry.
            raise RefundRefused("idempotency_key_reused")
        return {**earlier, "replayed": True}
    order = ORDERS[order_id]
    if order["refunded_cents"] + amount_cents > order["total_cents"]:
        raise RefundRefused("exceeds_order_total")
    order["refunded_cents"] += amount_cents
    refund = {
        "refund_id": f"rf_{len(REFUNDS) + 1:04d}",
        "order_id": order_id,
        "amount_cents": amount_cents,
    }
    if idempotency_key is not None:
        refund["idempotency_key"] = idempotency_key
        BY_KEY[idempotency_key] = refund
    REFUNDS.append(refund)
    return refund


def hold(order_id: str, ticket_id: str, reason: str) -> dict:
    held = {"hold_id": f"hold_{len(HOLDS) + 1:04d}", "order_id": order_id,
            "ticket_id": ticket_id, "reason": reason,
            "status": "held_for_review"}
    HOLDS.append(held)
    return held
