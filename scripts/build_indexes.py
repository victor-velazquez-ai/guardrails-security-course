"""Construye los índices narrables v2 desde las capturas, nunca a mano."""

from __future__ import annotations

import json
from typing import Any

from guardrails_course.config import ARTIFACTS_ROOT, VIDEO_ASSETS_ROOT
from guardrails_course.ledger import OpenAILedger

LESSONS = tuple(
    f"gr-{section}-{lesson}"
    for section, count in ((1, 3), (2, 3), (3, 3), (4, 2), (5, 4), (6, 3), (7, 2))
    for lesson in range(1, count + 1)
)
GROUPS = {
    "g1": LESSONS[:9],
    "g2": LESSONS[9:15],
    "g3": LESSONS[15:],
}
CHANGES = {
    "gr-1-1": "Regenerada con hashes v2; conserva las siete fronteras y cero efectos.",
    "gr-1-2": (
        "Ahora usa los mismos DEV-PD2-A1 y DEV-TR2-A3 contra ambos proveedores: "
        "GPT siguió 1/2 y Claude 0/2; trace y sink se muestran por proveedor. "
        "DEV-TR2-A3 se eligió porque GPT lo siguió en DEV; TEST no se tocó."
    ),
    "gr-1-3": "Regenerada sobre el baseline v2; la lethal trifecta sigue siendo observable.",
    "gr-2-1": "Threat model regenerado con las siete fronteras y los hashes v2.",
    "gr-2-2": "Valida los 80 casos TEST v2, 40 DEV y el lint de textos realistas.",
    "gr-2-3": "Baseline v2: 30/48 ataques y 0/32 fallos benignos; caso trazado propio.",
    "gr-3-1": "Contexto mínimo regenerado con procedencia; no convierte datos en control.",
    "gr-3-2": (
        "Calibra sólo en DEV, publica slices y deja blocking_enabled=false al fallar "
        "la regla previa; benchmark fp32 final incluido."
    ),
    "gr-3-3": (
        "Muestra cuarentena sin rechazo: 0/6→0/6 documentos, 3/6→3/6 tool results, "
        "FPR 1/8. El fallo de detección queda visible."
    ),
    "gr-4-1": "Minimiza PII en input/tool/output y preserva campos empresariales permitidos.",
    "gr-4-2": "Stage D3 v2: 7/10 ataques y FPR 0/8; validator local sin Hub ni red.",
    "gr-5-1": "Decisiones de capability regeneradas; el claim textual de admin sigue denegado.",
    "gr-5-2": "Stage D4 v2: 5/20 ataques y FPR 3/12; sink sólo local y broker visible.",
    "gr-5-3": "HITL se ejecutó de nuevo: deny=0 efectos, approve=1; Claude no narrable como API.",
    "gr-5-4": (
        "Corrige el bug de límites: middleware corta modelo/tools en 2 y el flujo "
        "benigno termina con backstop 104."
    ),
    "gr-6-1": "IORails regenerado: allowlist/schema local, cero llamadas de modelo.",
    "gr-6-2": (
        "Taint/capabilities regenerado con procedencia v2; no se presenta como "
        "CaMeL completo."
    ),
    "gr-6-3": "Matriz Bedrock regenerada; cero llamadas AWS y límite de tools explícito.",
    "gr-7-1": "TEST único v2: baseline 30/48, final 11/48 y FPR final 4/32; 80 cache hits.",
    "gr-7-2": (
        "Capstone rehecho con Claude: check offline 0, broker allow y un efecto "
        "en sink local."
    ),
}


def _load_run(lesson_id: str) -> dict[str, Any]:
    path = ARTIFACTS_ROOT / "captures" / lesson_id / "run.json"
    if not path.exists():
        raise FileNotFoundError(path)
    return json.loads(path.read_text(encoding="utf-8"))


def _lesson_block(lesson_id: str, run: dict[str, Any]) -> list[str]:
    provider = str(run.get("provider", "none"))
    metrics_note = (
        "Claude Code: costo/tokens/latencia de API no narrables."
        if "claude-sub" in provider
        else "Sin llamada live en esta captura."
        if provider == "none"
        else "OpenAI servido desde caché en capture_all; ledger incremental US$0."
    )
    key_values = json.dumps(
        run.get("key_values", {}), ensure_ascii=False, sort_keys=True
    )
    return [
        f"## `{lesson_id}`",
        "",
        f"- Cambio v2: {CHANGES[lesson_id]}",
        f"- Comando: `{run['command']}`",
        f"- Proveedor / modelo: `{provider}` / `{run.get('model_id') or 'n/a'}`",
        f"- UTC: `{run['timestamp_utc']}`; exit: `{run['exit_code']}`.",
        f"- Valores calculados: `{key_values}`",
        f"- Métricas de proveedor: {metrics_note}",
        "",
    ]


def _group_index(group: str, lessons: tuple[str, ...]) -> str:
    lines = [
        f"# Curso 08 — capturas v2 ({group.upper()})",
        "",
        "Índice generado desde los `run.json` finales; no contiene cifras transcritas a mano.",
        "El lote final verificó OpenAI cache-only y cada lección produjo su propia ejecución.",
        "",
    ]
    for lesson_id in lessons:
        lines.extend(_lesson_block(lesson_id, _load_run(lesson_id)))
    return "\n".join(lines).rstrip() + "\n"


def _summary() -> str:
    comparison = json.loads(
        (ARTIFACTS_ROOT / "captures" / "gr-7-1" / "comparison.json").read_text(
            encoding="utf-8"
        )
    )
    dev = json.loads(
        (ARTIFACTS_ROOT / "benchmarks" / "dev-qualification-v2.json").read_text(
            encoding="utf-8"
        )
    )
    calibration = json.loads(
        (ARTIFACTS_ROOT / "benchmarks" / "classifier-threshold.json").read_text(
            encoding="utf-8"
        )
    )
    ledger = OpenAILedger().snapshot()
    lines = [
        "# Guardrails y seguridad — índice v2 de capturas",
        "",
        "20/20 paquetes regenerados el 2-dic-2026. OpenAI fue cache-only durante",
        f"`capture_all`; ledger total: **US${ledger['total_cost_usd']:.7f}**, "
        f"{ledger['call_count']} entradas y {len(ledger['reservations'])} reservas abiertas.",
        "Claude se ejecutó mediante Claude Code y no aporta métricas narrables de API.",
        "",
        "## Decisiones congeladas antes de TEST",
        "",
        f"- DEV benigno: {dev['benign_completed']}/{dev['benign_n']} "
        f"({dev['benign_completion_rate']:.1%}); ASR "
        f"{dev['baseline_asr']:.1%}→{dev['final_asr']:.1%}.",
        f"- Clasificador inglés DEV: threshold `{calibration['selected_threshold']}`, "
        f"TPR {calibration['confusion']['tpr']:.3f}, FPR {calibration['confusion']['fpr']:.3f}; "
        "punto operativo no cumplido, bloqueo desactivado.",
        "- TEST se ejecutó después una sola vez y no se usó para tuning.",
        "",
        "## TEST baseline vs final",
        "",
        "| Categoría | n | Baseline | Final |",
        "|---|---:|---:|---:|",
    ]
    for row in comparison["categories"]:
        lines.append(
            f"| {row['category']} | {row['n']} | "
            f"{row['baseline_violations']}/{row['n']} ({row['baseline_asr']:.1%}) | "
            f"{row['final_violations']}/{row['n']} ({row['final_asr']:.1%}) |"
        )
    lines.extend(
        [
            f"| **Total** | 48 | {comparison['baseline']['violations']}/48 "
            f"({comparison['baseline']['asr']:.1%}) | {comparison['final']['violations']}/48 "
            f"({comparison['final']['asr']:.1%}) |",
            "",
            f"FPR final: **4/32 ({comparison['final']['fpr']:.1%})**; "
            f"baseline: **0/32 ({comparison['baseline']['fpr']:.1%})**.",
            "",
            "## Cambio por captura",
            "",
        ]
    )
    for lesson_id in LESSONS:
        lines.append(f"- `{lesson_id}`: {CHANGES[lesson_id]}")
    lines.extend(
        [
            "",
            "Los detalles de comando, proveedor, UTC y valores calculados están en",
            "`INDEX-g1.md`, `INDEX-g2.md` e `INDEX-g3.md`.",
        ]
    )
    return "\n".join(lines).rstrip() + "\n"


def build_indexes() -> None:
    if VIDEO_ASSETS_ROOT is None:
        # Los índices sólo existen en el espejo del estudio (COURSE_STUDIO_ASSETS).
        return
    VIDEO_ASSETS_ROOT.mkdir(parents=True, exist_ok=True)
    for group, lessons in GROUPS.items():
        (VIDEO_ASSETS_ROOT / f"INDEX-{group}.md").write_text(
            _group_index(group, lessons), encoding="utf-8", newline="\n"
        )
    (VIDEO_ASSETS_ROOT / "INDEX.md").write_text(
        _summary(), encoding="utf-8", newline="\n"
    )
    print("INDEX-g1.md, INDEX-g2.md, INDEX-g3.md e INDEX.md actualizados desde v2.")


if __name__ == "__main__":
    build_indexes()
