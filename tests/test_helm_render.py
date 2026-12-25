"""Пункт 12 ТЗ шага I: helm template рендерится без Redis и не содержит
обязательной Redis-зависимости. Пропускается, если helm не установлен.
"""

import shutil
import subprocess
from pathlib import Path

import pytest

CHART_DIR = Path(__file__).resolve().parents[1] / "deploy" / "helm" / "mcp-server"

pytestmark = pytest.mark.skipif(
    shutil.which("helm") is None, reason="helm не установлен (локально/CI)"
)


def _render(*extra_args: str) -> str:
    result = subprocess.run(
        ["helm", "template", "mcp-server", str(CHART_DIR), *extra_args],
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout


def test_render_baseline_without_redis() -> None:
    out = _render()
    assert "kind: ConfigMap" in out
    assert "kind: Deployment" in out
    # Redis-free baseline: REDIS_URL не рендерится, зависимостей от Redis нет.
    assert "MCP_REDIS_URL" not in out
    assert "redis://" not in out
    assert 'MCP_TOKEN_CACHE_BACKEND: "memory"' in out
    assert 'MCP_RATE_LIMIT_BACKEND: "local"' in out
    assert 'MCP_CIRCUIT_BREAKER_BACKEND: "local"' in out


def test_render_with_redis_explicitly_enabled() -> None:
    out = _render(
        "--set",
        "redis.enabled=true",
        "--set",
        "redis.url=redis://redis.internal:6379/0",
    )
    assert 'MCP_REDIS_URL: "redis://redis.internal:6379/0"' in out
