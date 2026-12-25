#!/usr/bin/env bash
# Общие хелперы для скриптов scripts/.
# Подключается (source), не запускается напрямую.
#
# Переопределяемые переменные окружения:
#   REGISTRY    реестр образов          (по умолчанию ghcr.io)
#   IMAGE_REPO  путь образа в реестре   (по умолчанию mvtataurov-tech/mcp-server)
#   TAG         тег образа              (по умолчанию version+git sha)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

REGISTRY="${REGISTRY:-ghcr.io}"
IMAGE_REPO="${IMAGE_REPO:-mvtataurov-tech/mcp-server}"

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m==]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "Нужен '$1', но не найден в PATH"
}

# semver из pyproject.toml + короткий git sha: 0.3.0-1a2b3c4 ("+" недопустим в docker-теге).
project_version() {
    local version sha
    version="$(sed -n 's/^version = "\([^"]*\)"/\1/p' pyproject.toml | head -n1)"
    [ -n "$version" ] || die "Не найдена версия в pyproject.toml"
    sha="$(git rev-parse --short HEAD 2>/dev/null || echo nogit)"
    printf '%s-%s' "$version" "$sha"
}

# Полный ref образа без тега: ghcr.io/mvtataurov-tech/mcp-server.
image_ref() {
    printf '%s/%s' "$REGISTRY" "$IMAGE_REPO"
}
