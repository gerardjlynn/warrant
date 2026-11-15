"""warrant MCP tool server: the same pipeline over MCP Streamable HTTP.

The delegated token arrives as the Authorization header on the MCP
connection — attached out of band by the MCP client, never visible to the
model. Denials are returned as structured tool results (not exceptions) so
the agent can explain them to the rep.
"""

from mcp.server import MCPServer
from mcp.server.mcpserver import Context

from . import core

HOST, PORT = "127.0.0.1", 8091

mcp = MCPServer("warrant-orders")


def _call(fn, ctx: Context, **params):
    authorization = (ctx.headers or {}).get("authorization")
    try:
        return fn(authorization, **params)
    except core.ToolDenied as e:
        return {"denied": True, "reason": e.reason}


@mcp.tool()
def get_order(order_id: str, ctx: Context) -> dict:
    """Look up a single order by its order ID. Amounts are integer cents."""
    return _call(core.get_order, ctx, order_id=order_id)


@mcp.tool()
def list_orders(account_id: str, ctx: Context) -> list | dict:
    """List all orders for an account ID."""
    return _call(core.list_orders, ctx, account_id=account_id)


@mcp.tool()
def issue_refund(order_id: str, amount_cents: int, ctx: Context,
                 idempotency_key: str | None = None) -> dict:
    """Issue a refund against an order. amount_cents is a positive integer
    number of cents (e.g. $40 = 4000). idempotency_key names this one
    intended refund -- when working a ticket, pass the ticket id. Asking again
    with the same key returns the refund already made instead of paying twice.
    A refund that would take the order past what was paid is refused."""
    return _call(core.issue_refund, ctx, order_id=order_id,
                 amount_cents=amount_cents, idempotency_key=idempotency_key)


@mcp.tool()
def hold_for_review(order_id: str, ticket_id: str, reason: str,
                    ctx: Context) -> dict:
    """Hand a ticket to a person instead of deciding it. Use it when the order
    record does not support what the ticket asks for, or you are not confident
    the refund is right. Pays nothing; the people who granted your authority
    see the hold and the reason. reason is one sentence saying what a person
    needs to check."""
    return _call(core.hold_for_review, ctx, order_id=order_id,
                 ticket_id=ticket_id, reason=reason)


if __name__ == "__main__":
    mcp.run(transport="streamable-http", host=HOST, port=PORT)
