"""Общие фикстуры: OpenAPI-спека и эфемерная RSA-пара для JWT-тестов.

Ключи генерируются в рантайме (cryptography) — зафиксированных приватных
ключей в репозитории нет, detect-secrets их не палит. JWK строится из
открытой степени по RFC 7517 (n/e — base64url без padding).
"""

import base64
import os
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import jwt as pyjwt
import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from mcp_gateway.spec_loader import get_spec_cache

FIXTURES_DIR = Path(__file__).parent / "fixtures"
SPEC_PATH = FIXTURES_DIR / "gateway_spec.yaml"

TEST_KID = "test-key-1"
TEST_ISSUER = "https://idp.test"
TEST_AUDIENCE = "mcp-gateway"


def _b64url(value: int) -> str:
    length = (value.bit_length() + 7) // 8
    return base64.urlsafe_b64encode(value.to_bytes(length, "big")).decode().rstrip("=")


@pytest.fixture(scope="session")
def rsa_keypair() -> RSAPrivateKey:
    """Эфемерная RSA-пара «IdP» (2048 бит — компромисс скорость/тест)."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def other_rsa_keypair() -> RSAPrivateKey:
    """Вторая пара — для проверки чужой подписи."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def jwk(rsa_keypair: RSAPrivateKey) -> dict[str, Any]:
    numbers = rsa_keypair.public_key().public_numbers()
    return {
        "kty": "RSA",
        "kid": TEST_KID,
        "use": "sig",
        "alg": "RS256",
        "n": _b64url(numbers.n),
        "e": _b64url(numbers.e),
    }


@pytest.fixture
def jwks(jwk: dict[str, Any]) -> dict[str, Any]:
    return {"keys": [jwk]}


@pytest.fixture
def make_token(rsa_keypair: RSAPrivateKey) -> Callable[..., str]:
    """Фабрика JWT: валидный токен по умолчанию + переопределение claims."""

    def _make(claims: dict[str, Any] | None = None) -> str:
        payload: dict[str, Any] = {
            "iss": TEST_ISSUER,
            "aud": TEST_AUDIENCE,
            "sub": "user-42",
            "client_id": "agent-x",
            "scopes": ["orders.read"],
            "iat": int(time.time()),
            "exp": int(time.time()) + 300,
        }
        payload.update(claims or {})
        return pyjwt.encode(payload, rsa_keypair, algorithm="RS256", headers={"kid": TEST_KID})

    return _make


@pytest.fixture
def fixture_spec() -> dict[str, Any]:
    """Тестовая спека внутренних сервисов (yaml)."""
    raw = SPEC_PATH.read_text(encoding="utf-8")
    spec: dict[str, Any] = yaml.safe_load(raw)
    return spec


@pytest.fixture(autouse=True)
def _reset_spec_cache() -> Iterator[None]:
    """Изоляция тестов от process-wide SpecCache (FIX(spec-cache)).

    load_spec/load_policy_spec кэшируют разобранные спеки в singleton'е по
    источнику; без очистки между тестами повторное использование того же
    источника (тот же URL/путь) видело бы устаревшую запись предыдущего теста.
    """
    yield
    get_spec_cache().clear()


def _gh_error_annotation(file: str, line: int, title: str, message: str) -> None:
    """Workflow-команда ::error:: → аннотация check-run в GitHub Actions.

    Job-логи runner'а доступны только с admin-правами, а аннотации читаются
    публичным API — так видно имя и трейсбек упавшего теста без доступа к логам.
    """
    escaped = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::error file={file},line={line},title={title}::{escaped}")


def pytest_runtest_logreport(report: pytest.TestReport) -> None:
    if os.environ.get("GITHUB_ACTIONS") != "true" or not report.failed:
        return
    file, line, _ = report.location
    _gh_error_annotation(
        file, (line or 0) + 1, f"pytest {report.when}", report.longreprtext or "failed"
    )


def pytest_collectreport(report: pytest.CollectReport) -> None:
    if os.environ.get("GITHUB_ACTIONS") != "true" or not report.failed:
        return
    _gh_error_annotation(
        str(report.path), 1, "pytest collect", report.longreprtext or "collection failed"
    )
