#!/usr/bin/env bash
# E2E smoke всего стека локально: dev IdP + 2 мок-сервиса + gateway.
#
#   bash scripts/smoke.sh
#
# Поднимает процессы, ждёт health'ы, гоняет scripts/smoke.py и убивает всё
# по trap'у (в т.ч. по Ctrl+C). Логи — в reports/smoke-*.log.

source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

IDP_PORT="${IDP_PORT:-8090}"
ORDERS_PORT="${ORDERS_PORT:-8081}"
CUSTOMERS_PORT="${CUSTOMERS_PORT:-8082}"
GATEWAY_PORT="${GATEWAY_PORT:-8080}"

require_cmd uv
require_cmd curl
mkdir -p reports
PIDS=()

cleanup() {
    log "Останавливаю процессы: ${PIDS[*]:-—}"
    for pid in "${PIDS[@]:-}"; do
        [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

wait_for() {  # wait_for <url> <имя>
    local url="$1" name="$2" deadline=$((SECONDS + 30))
    until curl -fsS "$url" >/dev/null 2>&1; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            die "$name не поднялся за 30s: $url (лог reports/smoke-$name.log)"
        fi
        sleep 0.5
    done
    log "$name готов: $url"
}

log "1/4 dev IdP :$IDP_PORT"
uv run python scripts/dev_idp.py --port "$IDP_PORT" >reports/smoke-idp.log 2>&1 &
PIDS+=($!)
wait_for "http://localhost:$IDP_PORT/jwks.json" "dev-idp"

log "2/4 мок-сервисы orders :$ORDERS_PORT, customers :$CUSTOMERS_PORT"
uv run python scripts/dev_services.py --name orders --port "$ORDERS_PORT" >reports/smoke-orders.log 2>&1 &
PIDS+=($!)
uv run python scripts/dev_services.py --name customers --port "$CUSTOMERS_PORT" >reports/smoke-customers.log 2>&1 &
PIDS+=($!)
wait_for "http://localhost:$ORDERS_PORT/health" "orders"
wait_for "http://localhost:$CUSTOMERS_PORT/health" "customers"

log "3/4 gateway :$GATEWAY_PORT (auth + token exchange на dev IdP)"
MCP_HOST=127.0.0.1 \
MCP_PORT="$GATEWAY_PORT" \
MCP_AUTH_ENABLED=true \
MCP_OIDC_ISSUER_URL="http://localhost:$IDP_PORT" \
MCP_OIDC_JWKS_URL="http://localhost:$IDP_PORT/jwks.json" \
MCP_RESOURCE_AUDIENCE=mcp-server \
MCP_TOKEN_EXCHANGE_URL="http://localhost:$IDP_PORT/token" \
MCP_TOKEN_EXCHANGE_CLIENT_ID=dev-gateway \
MCP_TOKEN_EXCHANGE_CLIENT_SECRET=dev-only-secret \
MCP_SERVICES_CONFIG_PATH=examples/services.local.yaml \
uv run python -m mcp_gateway.server >reports/smoke-gateway.log 2>&1 &
PIDS+=($!)
wait_for "http://localhost:$GATEWAY_PORT/health" "gateway"

log "4/4 smoke-проверки"
uv run python scripts/smoke.py \
    --gateway "http://localhost:$GATEWAY_PORT" \
    --idp "http://localhost:$IDP_PORT"