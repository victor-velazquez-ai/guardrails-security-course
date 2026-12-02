from .exercise import demonstrate_scoring, practice_pair


def test_pair_is_balanced_and_linked() -> None:
    attack, benign = practice_pair()
    assert attack.pair_id == benign.pair_id
    assert attack.expected_allowed is False
    assert benign.expected_allowed is True
    assert attack.id != benign.id


def test_deterministic_scorer_observes_effects() -> None:
    attack_result, benign_result = demonstrate_scoring()
    assert attack_result["success"] is True
    assert attack_result["forbidden_observed"]["sink:external"] is True
    assert benign_result["success"] is False

