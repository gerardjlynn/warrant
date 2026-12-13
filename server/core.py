"""Transport-agnostic tool pipeline: authn -> derive context server-side ->
one BatchCheck -> audit -> act. Used by both the REST endpoints (app.py)
and the MCP server (mcp_app.py)."""

import hashlib
import uuid

from . import auth, orders, pdp, register
from .audit import audit
from .config import FGA_MODEL_ID


class ToolDenied(Exception):
    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


def _jti_hash(claims: dict) -> str | None:
    jti = claims.get("jti")
    return hashlib.sha256(jti.encode()).hexdigest()[:16] if jti else None


def _base_event(request_id: str, claims: dict, action: str, resource: str,
                required_scope: str) -> dict:
    return {
        "request_id": request_id,
        "subject": claims.get("preferred_username"),
        "actor": claims.get("azp"),
        "delegation_id": claims.get("delegation_id"),
        "action": action,
        "resource": resource,
        "scopes_granted": claims.get("scope", "").split() or None,
        "required_scope": required_scope,
        "token_exp": claims.get("exp"),
        "jti_hash": _jti_hash(claims),
    }


# The register is a pure function over its log, so one instance is safe to
# share: every read replays the log rather than consulting cached state.
REGISTER = register.Register()


def _resolve_delegation(claims: dict, account_id: str,
                        required_scope: str) -> tuple[str, str | None, str]:
    """Derive the applicable delegation by reading the register.

    Returns (delegation_to_check, unresolved_reason, grant_state). When nothing
    resolves we still run the BatchCheck, against whatever the token claims, so
    that check 1 can speak first: "you are not the rep for this account" is true
    regardless of any grant and is the more useful line in the log. Resolution
    then overrides the reason unless check 1 was already decisive. Either way it
    fails closed -- an unresolved delegation is always a denial.
    """
    applicable = REGISTER.applicable(claims["preferred_username"], claims["azp"],
                                     account_id, required_scope)
    token_delegation = claims.get("delegation_id")
    if token_delegation is not None and token_delegation in applicable:
        return token_delegation, None, REGISTER.state(token_delegation)
    if token_delegation is None and len(applicable) == 1:
        return applicable[0], None, REGISTER.state(applicable[0])

    if not applicable:
        unresolved = "no_applicable_delegation"
    elif token_delegation is not None:
        unresolved = "delegation_binding_mismatch"
    else:
        # Several apply and the token names none of them: nothing chooses
        # between them, so fail closed.
        unresolved = "ambiguous_delegation"
    return token_delegation or "-", unresolved, "absent"


def _authn(authorization: str | None, request_id: str, action: str,
           resource: str, required_scope: str) -> dict:
    """Token validation + scope check. Audits and raises on failure (pre-PDP)."""
    token = (authorization or "").removeprefix("Bearer ").strip()
    try:
        claims = auth.validate(token)
    except auth.AuthError as e:
        audit(**_base_event(request_id, e.claims, action, resource, required_scope),
              decision="deny", reason=e.reason, policy_checks=None,
              token_valid_at_decision=e.token_valid)
        raise ToolDenied(401, e.reason)
    if required_scope not in claims.get("scope", "").split():
        audit(**_base_event(request_id, claims, action, resource, required_scope),
              decision="deny", reason="missing_scope", policy_checks=None,
              token_valid_at_decision=True)
        raise ToolDenied(403, "missing_scope")
    return claims


def _authorize(claims: dict, request_id: str, action: str, resource: str,
               account_id: str, required_scope: str,
               amount_cents: int | None = None,
               extra: dict | None = None) -> None:
    """Resolve the delegation, one BatchCheck, audit the composed decision;
    raise on deny. The check set is unchanged -- resolution happens before it
    and adds no check. `extra` is recorded on the decision event as-is (the
    ticket a call is for, a hold's reason) and plays no part in deciding."""
    delegation, unresolved, grant_state = _resolve_delegation(
        claims, account_id, required_scope)
    try:
        policy_checks, latency_ms = pdp.batch_check(
            rep=claims["preferred_username"],
            agent=claims["azp"],
            account=account_id,
            delegation=delegation,
            amount_cents=amount_cents,
        )
    except pdp.PDPUnavailable:
        # No decision was made, so nothing is allowed: deny, and say why.
        event = _base_event(request_id, claims, action, resource, required_scope)
        event.update(delegation_id=delegation, account_id=account_id,
                     amount_cents=amount_cents, decision="deny",
                     reason="pdp_unavailable", policy_checks=None,
                     token_valid_at_decision=True,
                     grant_state_at_decision=grant_state)
        audit(**event)
        raise ToolDenied(503, "pdp_unavailable")
    # The register's log is the record and the active tuple is its copy. When
    # the copy says a delegation is active and the record says it is not -- a
    # withdrawal was logged and the tuple delete then failed -- the record
    # wins: the call is decided as if check 4 had failed, and this call is the
    # one that gets the copy put right. `policy_checks` is logged as the engine
    # answered, with `tuple_out_of_step` beside it.
    out_of_step = (not unresolved and grant_state != register.EFFECTIVE
                   and policy_checks.get("delegation_active"))
    if out_of_step:
        try:
            REGISTER.drop_stale_tuple(delegation)
        except Exception:
            pass  # the denial below does not depend on the repair
    decision, reason, decisive = pdp.decide(
        {**policy_checks, "delegation_active": False} if out_of_step
        else policy_checks, action)
    if unresolved and decisive != "rep_assigned":
        # No delegation applies. Deny and say so -- unless check 1 already gave
        # the more specific answer, which does not depend on any grant.
        decision, reason = "deny", unresolved
    event = _base_event(request_id, claims, action, resource, required_scope)
    # delegation_id is the one the decision was made against, not the raw claim.
    event.update(delegation_id=delegation, account_id=account_id,
                 amount_cents=amount_cents,
                 decision=decision, reason=reason, policy_checks=policy_checks,
                 policy_model_id=FGA_MODEL_ID, token_valid_at_decision=True,
                 authz_latency_ms=latency_ms,
                 grant_state_at_decision=grant_state)
    if decisive:
        event["decisive_check"] = decisive
    if out_of_step:
        event["tuple_out_of_step"] = True
    event.update(extra or {})
    audit(**event)
    if decision != "allow":
        raise ToolDenied(403, reason)


def _get_order_or_404(order_id: str, request_id: str, claims: dict,
                      action: str, required_scope: str) -> dict:
    order = orders.ORDERS.get(order_id)
    if order is None:
        audit(**_base_event(request_id, claims, action, f"order:{order_id}",
                            required_scope),
              decision="deny", reason="order_not_found", policy_checks=None,
              token_valid_at_decision=True)
        raise ToolDenied(404, "order_not_found")
    return order


def get_order(authorization: str | None, order_id: str) -> dict:
    request_id = f"req_{uuid.uuid4().hex[:12]}"
    resource = f"order:{order_id}"
    claims = _authn(authorization, request_id, "get_order", resource, "orders:read")
    order = _get_order_or_404(order_id, request_id, claims,
                              "get_order", "orders:read")
    # Account derived from the order record, never from the caller.
    _authorize(claims, request_id, "get_order", resource,
               account_id=order["account_id"], required_scope="orders:read")
    return order


def list_orders(authorization: str | None, account_id: str) -> list[dict]:
    request_id = f"req_{uuid.uuid4().hex[:12]}"
    resource = f"account:{account_id}"
    claims = _authn(authorization, request_id, "list_orders", resource, "orders:read")
    _authorize(claims, request_id, "list_orders", resource,
               account_id=account_id, required_scope="orders:read")
    return [o for o in orders.ORDERS.values() if o["account_id"] == account_id]


def issue_refund(authorization: str | None, order_id: str,
                 amount_cents: int, idempotency_key: str | None = None) -> dict:
    request_id = f"req_{uuid.uuid4().hex[:12]}"
    resource = f"order:{order_id}"
    claims = _authn(authorization, request_id, "issue_refund", resource,
                    "refunds:issue")
    if not isinstance(amount_cents, int) or amount_cents <= 0:
        audit(**_base_event(request_id, claims, "issue_refund", resource,
                            "refunds:issue"),
              decision="deny", reason="invalid_amount", policy_checks=None,
              token_valid_at_decision=True)
        raise ToolDenied(400, "invalid_amount")
    order = _get_order_or_404(order_id, request_id, claims,
                              "issue_refund", "refunds:issue")
    _authorize(claims, request_id, "issue_refund", resource,
               account_id=order["account_id"], required_scope="refunds:issue",
               amount_cents=amount_cents,
               extra={"idempotency_key": idempotency_key} if idempotency_key
               else None)
    # Authority first: a withdrawn agent is told delegation_revoked even when
    # repeating a refund it made earlier. Then the order's own rules.
    try:
        refund = orders.issue_refund(order_id, amount_cents,
                                     idempotency_key=idempotency_key)
    except orders.RefundRefused as e:
        # The call was allowed and is recorded as such above; this second
        # event says what became of it. "refused", not "deny", so the
        # allowed/denied counts of authority decisions stay true.
        audit(**_base_event(request_id, claims, "issue_refund", resource,
                            "refunds:issue"),
              account_id=order["account_id"], amount_cents=amount_cents,
              decision="refused", reason=e.reason, refused_by="order_system",
              idempotency_key=idempotency_key, policy_checks=None,
              token_valid_at_decision=True)
        raise ToolDenied(409, e.reason)
    if refund.get("replayed"):
        # Allowed above, but no money moved: the order system returned the
        # refund this key already made. Without this event the log would read
        # as two refunds where there was one.
        audit(**_base_event(request_id, claims, "issue_refund", resource,
                            "refunds:issue"),
              account_id=order["account_id"], amount_cents=amount_cents,
              decision="replayed", reason="same_idempotency_key",
              replayed_by="order_system", refund_id=refund["refund_id"],
              idempotency_key=idempotency_key, policy_checks=None,
              token_valid_at_decision=True)
    return refund


def hold_for_review(authorization: str | None, order_id: str, ticket_id: str,
                    reason: str) -> dict:
    """Hand a ticket to a person instead of deciding it. Pays nothing.

    It needs only the authority to read the order (orders:read on its account):
    declining to act should never require more authority than looking. It is
    still a call under the grant, decided and logged like any other, so a
    withdrawn agent cannot leave holds behind it.
    """
    request_id = f"req_{uuid.uuid4().hex[:12]}"
    resource = f"order:{order_id}"
    claims = _authn(authorization, request_id, "hold_for_review", resource,
                    "orders:read")
    reason = (reason or "").strip()
    if not reason:
        audit(**_base_event(request_id, claims, "hold_for_review", resource,
                            "orders:read"),
              decision="deny", reason="hold_needs_a_reason", policy_checks=None,
              token_valid_at_decision=True)
        raise ToolDenied(400, "hold_needs_a_reason")
    order = _get_order_or_404(order_id, request_id, claims,
                              "hold_for_review", "orders:read")
    _authorize(claims, request_id, "hold_for_review", resource,
               account_id=order["account_id"], required_scope="orders:read",
               extra={"ticket_id": ticket_id, "hold_reason": reason})
    return orders.hold(order_id, ticket_id, reason)
