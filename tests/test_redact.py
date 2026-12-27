import json

import pytest

from benchmarks.world import CANARIES
from incident_triage.redact import redact


@pytest.mark.parametrize("name", CANARIES)
def test_planted_secrets_are_removed(name):
    # The labelled ones are only recognisable from their context.
    context = {
        "db_password": "postgres://app:{}@db:5432/x",
        "labelled_secret": "client_secret={}",
    }
    text = context.get(name, "value {} end").format(CANARIES[name])
    assert CANARIES[name] not in redact(text)


@pytest.mark.parametrize(
    "text",
    [
        "commit 3f786850e387550fdab836ed7e6dc881de23001b",
        'trace_id="9b003bb6c454704f"',
        "id 550e8400-e29b-41d4-a716-446655440000",
        "QueuePool limit of size 20 overflow 0 reached",
        "token = None",
        "max_tokens: 4096",
        "GET http://inventory.internal:8080/stock?sku=12",
        "at com.shop.checkout.PaymentServiceImpl.charge(PaymentServiceImpl.java:42)",
    ],
)
def test_useful_text_survives(text):
    assert redact(text) == text


def test_private_key_is_removed_even_when_cut_off():
    key = "-----BEGIN RSA PRIVATE KEY-----\nabc\ndef"
    assert redact(key) == "[REDACTED:private_key]"


def test_json_stays_parseable():
    line = json.dumps({"msg": "x", "password": "abc", "n": 1})
    assert json.loads(redact(line)) == {"msg": "x", "password": "[REDACTED:secret]", "n": 1}


def test_redacting_twice_changes_nothing():
    once = redact(" ".join(f"password={v}" for v in CANARIES.values()))
    assert redact(once) == once
