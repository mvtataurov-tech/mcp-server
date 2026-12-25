#!/usr/bin/env bash
# Сборка Docker-образа mcp-server.
#
# Использование:
#   bash scripts/build.sh              # тег = version+git sha, локально (--load)
#   bash scripts/build.sh --push       # + push в реестр (нужен docker login)
#   bash scripts/build.sh --latest     # + дополнительный тег :latest
#   TAG=v1.2.3 bash scripts/build.sh   # явный тег
#
# Env: REGISTRY (ghcr.io), IMAGE_REPO (mvtataurov-tech/mcp-server), TAG.
# BuildKit-кэш при --push: --cache-from предыдущего образа реестра
# (best effort — если образа ещё нет, кэш просто не используется).

source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

PUSH=false
LATEST=false
TAG="${TAG:-$(project_version)}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --push) PUSH=true ;;
        --latest) LATEST=true ;;
        *) die "Неизвестный аргумент: $1 (ожидается --push / --latest)" ;;
    esac
    shift
done

require_cmd docker

IMAGE="$(image_ref)"
TAGS=(-t "$IMAGE:$TAG")
if [ "$LATEST" = true ]; then
    TAGS+=( -t "$IMAGE:latest" )
fi

BUILD_ARGS=(--platform linux/amd64 "${TAGS[@]}")
if [ "$PUSH" = true ]; then
    BUILD_ARGS+=(
        --cache-from "$IMAGE:$TAG"
        --cache-from "$IMAGE:latest"
        --push
    )
else
    # Локальная сборка: кладём результат в docker daemon.
    BUILD_ARGS+=(--load)
fi

log "Сборка $IMAGE:$TAG (latest=$LATEST push=$PUSH)"
DOCKER_BUILDKIT=1 docker buildx build "${BUILD_ARGS[@]}" .

log "Готово: ${IMAGE}:${TAG}"
