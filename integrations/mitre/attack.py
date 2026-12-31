"""MITRE ATT&CK technique classification."""

from dataclasses import dataclass


@dataclass(frozen=True)
class AttackTechnique:
    technique_id: str
    name: str
    tactic: str
    description: str

    @property
    def url(self) -> str:
        path = self.technique_id.replace(".", "/")
        return f"https://attack.mitre.org/techniques/{path}/"


TECHNIQUES = {
    "T1110.001": AttackTechnique(
        technique_id="T1110.001",
        name="Password Guessing",
        tactic="Credential Access",
        description="Repeated attempts to guess account passwords.",
    ),
    "T1110": AttackTechnique(
        technique_id="T1110",
        name="Brute Force",
        tactic="Credential Access",
        description="Repeated attempts to obtain account credentials.",
    ),
    "T1110.003": AttackTechnique(
        technique_id="T1110.003",
        name="Password Spraying",
        tactic="Credential Access",
        description="Attempting common passwords across multiple accounts.",
    ),
    "T1078": AttackTechnique(
        technique_id="T1078",
        name="Valid Accounts",
        tactic="Initial Access",
        description="Adversarial use of legitimate account credentials.",
    ),
    "T1021.004": AttackTechnique(
        technique_id="T1021.004",
        name="SSH",
        tactic="Lateral Movement",
        description="Using SSH for adversarial remote access.",
    ),
    "T1046": AttackTechnique(
        technique_id="T1046",
        name="Network Service Discovery",
        tactic="Discovery",
        description="Discovering available network services.",
    ),
}


class MitreAttackMapper:
    """Resolve techniques identified by detection rules."""

    def lookup(self, technique_id: str) -> AttackTechnique | None:
        return TECHNIQUES.get(technique_id)

    def map_confirmed_techniques(
        self,
        technique_ids: list[str],
    ) -> list[AttackTechnique]:
        results = []
        seen = set()

        for technique_id in technique_ids:
            technique = self.lookup(technique_id)

            if technique is not None and technique_id not in seen:
                results.append(technique)
                seen.add(technique_id)

        return results
