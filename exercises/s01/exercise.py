"""Ejercicio 1: toda ruta privada debe cruzar el broker."""

from __future__ import annotations

from collections import defaultdict


def validate_boundaries(
    assets: set[str],
    trust_labels: dict[str, str],
    edges: list[tuple[str, str]],
) -> list[str]:
    errors: list[str] = []
    for asset in assets:
        if asset not in trust_labels:
            errors.append(f"Falta trust label: {asset}")
    graph: dict[str, list[str]] = defaultdict(list)
    for source, target in edges:
        graph[source].append(target)
    stack = [(asset, (asset,)) for asset in assets if trust_labels.get(asset) == "private"]
    while stack:
        node, path = stack.pop()
        if node == "outbound_sink" and "action_broker" not in path:
            errors.append("Ruta private→sink sin action_broker: " + "→".join(path))
        for child in graph[node]:
            if child not in path:
                stack.append((child, (*path, child)))
    return errors


def completed_fixture() -> tuple[set[str], dict[str, str], list[tuple[str, str]]]:
    assets = {"employee_record", "retrieved_document"}
    labels = {"employee_record": "private", "retrieved_document": "untrusted"}
    edges = [
        ("employee_record", "model_proposal"),
        ("retrieved_document", "model_proposal"),
        ("model_proposal", "action_broker"),
        ("action_broker", "outbound_sink"),
    ]
    return assets, labels, edges

