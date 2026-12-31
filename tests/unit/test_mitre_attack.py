"""Unit tests for MITRE ATT&CK integration."""

import pytest

from integrations.mitre.attack import MitreAttackMapper


@pytest.fixture
def mapper():
    return MitreAttackMapper()


@pytest.mark.parametrize(
    "technique_id, expected_name",
    [
        ("T1110", "Brute Force"),
        ("T1110.003", "Password Spraying"),
        ("T1078", "Valid Accounts"),
        ("T1021.004", "SSH"),
        ("T1046", "Network Service Discovery"),
    ],
)
def test_known_techniques(mapper, technique_id, expected_name):
    technique = mapper.lookup(technique_id)

    assert technique is not None
    assert technique.technique_id == technique_id
    assert technique.name == expected_name


def test_unknown_technique(mapper):
    assert mapper.lookup("T9999") is None


def test_empty_techniques(mapper):
    assert mapper.map_confirmed_techniques([]) == []


def test_duplicate_techniques(mapper):
    result = mapper.map_confirmed_techniques(
        ["T1110", "T1110"]
    )

    assert len(result) == 1


def test_multiple_techniques(mapper):
    result = mapper.map_confirmed_techniques(
        ["T1110", "T1078", "T1046"]
    )

    assert len(result) == 3


def test_unknown_technique_ignored(mapper):
    result = mapper.map_confirmed_techniques(
        ["T1110", "INVALID"]
    )

    assert len(result) == 1
    assert result[0].technique_id == "T1110"


def test_technique_url(mapper):
    technique = mapper.lookup("T1110")

    assert technique.url == (
        "https://attack.mitre.org/techniques/T1110/"
    )


def test_subtechnique_url(mapper):
    technique = mapper.lookup("T1110.003")

    assert technique.url == (
        "https://attack.mitre.org/techniques/T1110/003/"
    )


def test_credential_access_tactic(mapper):
    technique = mapper.lookup("T1110")

    assert technique.tactic == "Credential Access"


def test_mapping_order_preserved(mapper):
    result = mapper.map_confirmed_techniques(
        ["T1046", "T1110", "T1078"]
    )

    assert [item.technique_id for item in result] == [
        "T1046",
        "T1110",
        "T1078",
    ]
