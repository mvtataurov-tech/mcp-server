#!/usr/bin/env bash
# Деплой mcp-server в Kubernetes.
#
# Использование:
#   bash scripts/deploy.sh                    # image = version+git sha текущего checkout'а
#   IMAGE=ghcr.io/…/mcp-server:v1.2.3 bash scripts/deploy.sh
#   TAG=v1.2.3 bash scripts/deploy.sh         # тег подставится к дефолтному репо
#
# Что делает:
#   1. создаёт namespace (idempotent) и применяет манифесты deploy/k8s/0*.yaml;
#   2. если задан MCP_TOKEN_EXCHANGE_CLIENT_SECRET — создаёт/обновляет Secret
#      mcp-server-secrets из env (секрет живёт в CI/K8s, не в git);
#   3. kubectl set image + rollout status;
#   4. smoke-check: curl /health и /ready внутри пода (или по SMOKE_URL).
#
# Env: K8S_NAMESPACE (mcp-server), DEPLOYMENT (mcp-server), CONTAINER
# (mcp-server), ROLLOUT_TIMEOUT (180s), SMOKE_URL (опционально — внешний URL).

source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

K8S_NAMESPACE="${K8S_NAMESPACE:-mcp-server}"
DEPLOYMENT="${DEPLOYMENT:-mcp-server}"
CONTAINER="${CONTAINER:-mcp-server}"
ROLLOUT_TIMEOUT="${ROLLOUT_TIMEOUT:-180s}"
SMOKE_URL="${SMOKE_URL:-}"
TAG="${TAG:-$(project_version)}"
IMAGE="${IMAGE:-$(image_ref):$TAG}"

MANIFEST_DIR="$ROOT_DIR/deploy/k8s"

require_cmd kubectl

log "Namespace: $K8S_NAMESPACE | Image: $IMAGE"

# --- 0. Namespace (idempotent) — до apply, иначе манифесты упадут ---
if ! kubectl get namespace "$K8S_NAMESPACE" >/dev/null 2>&1; then
    log "Создаю namespace $K8S_NAMESPACE"
    kubectl create namespace "$K8S_NAMESPACE"
fi

# --- 1. Манифесты (только пронумерованные; secret.example.yaml — образец) ---
for manifest in "$MANIFEST_DIR"/0*.yaml; do
    log "kubectl apply -f $(basename "$manifest")"
    kubectl apply -f "$manifest"
done

# --- 2. Secret из env (если задан) ---
if [ -n "${MCP_TOKEN_EXCHANGE_CLIENT_SECRET:-}" ]; then
    log "Secret mcp-server-secrets: создаю/обновляю из env"
    kubectl -n "$K8S_NAMESPACE" create secret generic mcp-server-secrets \
        --from-literal=MCP_TOKEN_EXCHANGE_CLIENT_ID="${MCP_TOKEN_EXCHANGE_CLIENT_ID:-mcp-server}" \
        --from-literal=MCP_TOKEN_EXCHANGE_CLIENT_SECRET="$MCP_TOKEN_EXCHANGE_CLIENT_SECRET" \
        --dry-run=client -o yaml | kubectl apply -f -
else
    warn "MCP_TOKEN_EXCHANGE_CLIENT_SECRET не задан — secret не тронут"
    warn "(token exchange выключен; в проде задайте его из K8s Secret/CI env)"
fi

# --- 3. Образ + rollout ---
log "set image $DEPLOYMENT/$CONTAINER -> $IMAGE"
kubectl -n "$K8S_NAMESPACE" set image "deployment/$DEPLOYMENT" "$CONTAINER=$IMAGE"

log "rollout status (timeout $ROLLOUT_TIMEOUT)"
kubectl -n "$K8S_NAMESPACE" rollout status "deployment/$DEPLOYMENT" --timeout="$ROLLOUT_TIMEOUT"

# --- 4. Smoke-check ---
if [ -n "$SMOKE_URL" ]; then
    require_cmd curl
    log "Smoke: $SMOKE_URL/health и /ready"
    curl -fsS "$SMOKE_URL/health" >/dev/null || die "/health не ответил на $SMOKE_URL"
    curl -fsS "$SMOKE_URL/ready"  >/dev/null || warn "/ready не готов (спека/Redis?) — проверьте логи"
else
    POD="$(kubectl -n "$K8S_NAMESPACE" get pod -l app=mcp-server \
        -o jsonpath='{.items[0].metadata.name}')"
    [ -n "$POD" ] || die "Поды не найдены после rollout"
    log "Smoke: kubectl exec $POD curl /health и /ready"
    kubectl -n "$K8S_NAMESPACE" exec "$POD" -- \
        curl -fsS http://localhost:8080/health >/dev/null \
        || die "/health не ответил внутри пода $POD"
    kubectl -n "$K8S_NAMESPACE" exec "$POD" -- \
        curl -fsS http://localhost:8080/ready >/dev/null \
        || warn "/ready не готов (спека/Redis?) — проверьте логи"
fi

log "Деплой завершён: $IMAGE в ns/$K8S_NAMESPACE"
