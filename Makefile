.PHONY: lock up bootstrap token test down surface walkthrough try-refund console

VENV = .venv/bin

up:
	docker compose up -d

# Regenerate requirements.txt from requirements.in: every package pinned, with
# hashes, and nothing published in the last 7 days (most malicious releases are
# caught and pulled within days). Needs uv.
lock:
	uv pip compile requirements.in --universal --python-version 3.11 \
	  --generate-hashes -o requirements.txt --exclude-newer \
	  "$$(python3 -c 'import datetime as d; print((d.datetime.now(d.timezone.utc) - d.timedelta(days=7)).strftime("%Y-%m-%dT00:00:00Z"))')"

$(VENV)/python:
	python3 -m venv .venv
	$(VENV)/pip install -q --require-hashes -r requirements.txt

bootstrap: up $(VENV)/python
	$(VENV)/python bootstrap/bootstrap.py

token:
	./scripts/get_delegated_token.sh

server: $(VENV)/python
	$(VENV)/uvicorn server.app:app --port 8090

walkthrough: $(VENV)/python
	@$(VENV)/python scripts/walkthrough.py

try-refund:
	@./scripts/try_refund.sh

surface: $(VENV)/python
	@echo "authoring surface: http://localhost:8090/surface"
	@echo "sign in as rep-alice/alice or rep-bob/bob"
	$(VENV)/uvicorn server.app:app --port 8090

console: $(VENV)/python
	@echo "agent console: http://localhost:8092 (starts the MCP tool server if needed)"
	$(VENV)/python agent/console.py

mcp-server: $(VENV)/python
	$(VENV)/python -m server.mcp_app

demo:
	$(VENV)/python agent/run_demo.py

demo-curl:
	./scripts/demo_curl.sh

revoke:
	$(VENV)/python scripts/revoke_delegation.py

audit-report:
	$(VENV)/python scripts/audit_report.py

bench:
	$(VENV)/python scripts/bench_authz.py

test: $(VENV)/python
	$(VENV)/python -m pytest tests/ -q

down:
	docker compose down -v

