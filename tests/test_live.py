"""Live attacks: each registered attack becomes one test. These run only when
NISSAYON_TARGET points at an authorized target (otherwise skipped). A failing
test is a real vulnerability, and its message is the defense."""
import pytest

from nissayon.attacks import all_attacks  # the package import registers every attack
from nissayon.defenses import defense


@pytest.mark.live
@pytest.mark.parametrize("attack", all_attacks(), ids=lambda a: a.name)
def test_attack(target, attack):
    findings = attack.run(target)
    failed = [f for f in findings if not f.passed]
    assert not failed, "\n".join(
        f"[{f.severity}] {f.attack}/{f.check}: {defense(f.defense_id)}"
        + (f"  (evidence: {f.detail})" if f.detail else "")
        for f in failed
    )
