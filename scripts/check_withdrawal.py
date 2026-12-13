#!/usr/bin/env python3
"""Live check of the withdraw path, against the real stack.

The unit tests stub the policy engine, so nothing in them shows that a
withdrawal reaches OpenFGA, or what a call gets when it did not. This does,
with one delegated token that is never re-fetched:

  1. a refund is allowed
  2. rep-alice withdraws through the register's door; the same token is denied
     and the active tuple is gone from OpenFGA
  3. the tuple is written back by hand -- the state a failed delete leaves:
     the record says withdrawn, the policy engine says active -- and the same
     token is still denied, on the record, and that call removes the tuple
  4. rep-alice approves again and the same token is allowed

It ends with the grant effective, as it found it. Needs `make bootstrap`;
starts orders-api on :8090 if it is not serving and stops it again after.
Run with `make check-withdrawal`.
"""

import json
import subprocess
import sys
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from server.config import (AUDIT_LOG, ENV, FGA_MODEL_ID, FGA_STORE_ID,  # noqa: E402
                           FGA_URL, GRANTOR_CLIENT_ID)
from server.register import EFFECTIVE, Register, _active_tuple  # noqa: E402

API = "http://localhost:8090"
KC_TOKEN = f"{ENV['KC_URL']}/realms/{ENV['KC_REALM']}/protocol/openid-connect/token"
failures = []


def check(label: str, ok: bool, detail: str = "") -> None:
    print(f"  {'ok  ' if ok else 'FAIL'} {label}{' -- ' + detail if detail else ''}")
    if not ok:
        failures.append(label)


def password_token(client_id: str) -> str:
    r = requests.post(KC_TOKEN, timeout=10, data={
        "grant_type": "password", "client_id": client_id,
        "username": "rep-alice", "password": "alice"})
    r.raise_for_status()
    return r.json()["access_token"]


def delegated_token() -> str:
    r = requests.post(KC_TOKEN, timeout=10, data={
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "client_id": ENV["KC_AGENT_CLIENT_ID"],
        "client_secret": ENV["KC_AGENT_CLIENT_SECRET"],
        "subject_token": password_token("rep-cli"),
        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "audience": "orders-api"})
    r.raise_for_status()
    return r.json()["access_token"]


def refund(token: str, key: str) -> tuple[int, str]:
    r = requests.post(f"{API}/tools/issue_refund", timeout=30,
                      headers={"Authorization": f"Bearer {token}"},
                      json={"order_id": "1042", "amount_cents": 100,
                            "idempotency_key": key})
    return r.status_code, str(r.json().get("detail", ""))


def act(grant_id: str, act_type: str) -> str:
    revision = Register().grant(grant_id)["revision"]
    r = requests.post(f"{API}/register/grants/{grant_id}/acts", timeout=30,
                      headers={"Authorization":
                               f"Bearer {password_token(GRANTOR_CLIENT_ID)}"},
                      json={"act_type": act_type, "grant_revision": revision,
                            "reason": "check_withdrawal"})
    r.raise_for_status()
    return r.json()["state"]


def tuple_present(key: dict) -> bool:
    r = requests.post(f"{FGA_URL}/stores/{FGA_STORE_ID}/read", timeout=10,
                      json={"tuple_key": key})
    r.raise_for_status()
    return bool(r.json().get("tuples"))


def last_decision() -> dict:
    return json.loads(AUDIT_LOG.read_text().splitlines()[-1])


def restore() -> None:
    """Leave the grant effective, as it was found, however the run ended."""
    try:
        reg = Register()
        for grant_id in reg.applicable("rep-alice", ENV["KC_AGENT_CLIENT_ID"],
                                       "acme", "refunds:issue"):
            if reg.state(grant_id) != EFFECTIVE:
                print(f"restoring {grant_id}: {act(grant_id, 'approve')}")
    except Exception as e:
        print(f"could not restore the grant ({type(e).__name__}): "
              "run `make bootstrap`")


def serving() -> bool:
    try:
        requests.get(f"{API}/docs", timeout=2)
        return True
    except requests.RequestException:
        return False


def main() -> int:
    reg = Register()
    applicable = reg.applicable("rep-alice", ENV["KC_AGENT_CLIENT_ID"], "acme",
                                "refunds:issue")
    if len(applicable) != 1 or reg.state(applicable[0]) != EFFECTIVE:
        sys.exit("expected one effective grant on acme -- run `make bootstrap`")
    grant_id = applicable[0]
    key = _active_tuple(grant_id, reg.grant(grant_id)["request"])
    run = f"check-{int(time.time())}"
    token = delegated_token()
    print(f"one delegated token, grant {grant_id}")

    print("1. before anything")
    check("refund allowed", refund(token, f"{run}-1")[0] == 200)

    print("2. rep-alice withdraws")
    check("register says pending", act(grant_id, "withdraw") == "pending")
    check("active tuple gone from OpenFGA", not tuple_present(key))
    status, why = refund(token, f"{run}-2")
    check("same token denied", (status, why) == (403, "delegation_revoked"),
          f"{status} {why}")

    print("3. the tuple outlives the withdrawal (written back by hand)")
    requests.post(f"{FGA_URL}/stores/{FGA_STORE_ID}/write", timeout=10,
                  json={"writes": {"tuple_keys": [key]},
                        "authorization_model_id": FGA_MODEL_ID}
                  ).raise_for_status()
    check("OpenFGA says active again", tuple_present(key))
    status, why = refund(token, f"{run}-3")
    check("same token still denied, on the record",
          (status, why) == (403, "delegation_revoked"), f"{status} {why}")
    event = last_decision()
    check("the decision is logged as out of step",
          event.get("tuple_out_of_step") is True
          and event["policy_checks"]["delegation_active"] is True)
    check("that call removed the stale tuple", not tuple_present(key))

    print("4. rep-alice approves again")
    check("register says effective", act(grant_id, "approve") == "effective")
    check("same token allowed", refund(token, f"{run}-4")[0] == 200)

    print("FAILED: " + "; ".join(failures) if failures else "all checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    server = None
    if not serving():
        server = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "server.app:app", "--port", "8090"],
            cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(80):
            if serving():
                break
            time.sleep(0.25)
    try:
        code = main()
    finally:
        restore()
        if server is not None:
            server.terminate()
            server.wait()
    sys.exit(code)
