"""Collector key generation and verification tests."""

from backend.core.collector_security import (
    generate_collector_key,
    parse_collector_key,
    verify_collector_key,
)


def test_generated_key_identity():
    material = generate_collector_key()

    assert parse_collector_key(material.key) == material.collector_id
    assert len(material.digest) == 64


def test_valid_key_verification():
    material = generate_collector_key()

    assert verify_collector_key(material.key, material.digest)


def test_incorrect_key_rejected():
    first = generate_collector_key()
    second = generate_collector_key()

    assert not verify_collector_key(first.key, second.digest)


def test_malformed_key_rejected():
    material = generate_collector_key()

    assert not verify_collector_key("invalid-key", material.digest)


def test_key_rotation():
    first = generate_collector_key()
    second = generate_collector_key(first.collector_id)

    assert first.collector_id == second.collector_id
    assert first.key != second.key
    assert first.digest != second.digest

    assert not verify_collector_key(first.key, second.digest)


def test_secret_representation_protected():
    material = generate_collector_key()

    assert material.key not in repr(material)
    assert material.digest not in repr(material)
