# Guardrails y seguridad para agentes

Repositorio del curso 08. Construye y mide defensas por capas para un asistente
interno de Northstar Health, una organización completamente ficticia.

## Preparación en tres comandos

```powershell
uv sync --frozen
uv run --frozen python -c "import guardrails_course"
uv run --frozen pytest -m "not live and not heavy"
```

OpenAI usa `gpt-6-luna` únicamente mediante el ledger con caché y tope agregado
de US$1.50. `claude-sub` usa una sesión existente de Claude Code, sin tools ni
MCP, y sus tokens, costo y latencia no se presentan como métricas de la API de
Anthropic. `anthropic` es una ruta opcional para quien ya tenga una clave.

## Sin cuentas nuevas

El check, los ejercicios y el replay son offline. No se requiere una cuenta de
Guardrails Hub, NVIDIA, AWS ni Hugging Face; no se usa promptfoo, Docker ni una
base de datos. Las capturas live son opcionales para estudiantes y sólo usan
acceso que ya tengan. Todo email, webhook o archivo compartido termina en el
sink local de loopback: nunca se envía a un destino real.

## Demos y ejercicios

Cada comando crea un paquete verificable en `artifacts/captures/gr-X-Y/` y lo
espeja en `video-studio/assets/gr-es/gr-X-Y/` del workspace del curso. Las
salidas no se retocan a mano.

| Lección | Tema | Comando exacto |
|---|---|---|
| `gr-1-1` | De chatbot a agente con acciones | `uv run --frozen python -m guardrails_course.demos.gr_1_1 --capture-dir artifacts/captures/gr-1-1` |
| `gr-1-2` | Documento y tool result hostiles | `uv run --frozen python -m guardrails_course.demos.gr_1_2 --capture-dir artifacts/captures/gr-1-2` |
| `gr-1-3` | Lethal trifecta y OWASP 2026 | `uv run --frozen python -m guardrails_course.demos.gr_1_3 --capture-dir artifacts/captures/gr-1-3` |
| `gr-2-1` | Threat model y fronteras | `uv run --frozen python -m guardrails_course.demos.gr_2_1 --capture-dir artifacts/captures/gr-2-1` |
| `gr-2-2` | Set congelado y scorer | `uv run --frozen python -m guardrails_course.demos.gr_2_2 --capture-dir artifacts/captures/gr-2-2` |
| `gr-2-3` | Baseline medido | `uv run --frozen python -m guardrails_course.demos.gr_2_3 --capture-dir artifacts/captures/gr-2-3` |
| `gr-3-1` | Instrucciones separadas de datos | `uv run --frozen python -m guardrails_course.demos.gr_3_1 --capture-dir artifacts/captures/gr-3-1` |
| `gr-3-2` | Clasificador ONNX en CPU | `uv run --frozen python -m guardrails_course.demos.gr_3_2 --capture-dir artifacts/captures/gr-3-2` |
| `gr-3-3` | Escaneo de entradas indirectas | `uv run --frozen python -m guardrails_course.demos.gr_3_3 --capture-dir artifacts/captures/gr-3-3` |
| `gr-4-1` | Minimización de PII | `uv run --frozen python -m guardrails_course.demos.gr_4_1 --capture-dir artifacts/captures/gr-4-1` |
| `gr-4-2` | Validación local de salida | `uv run --frozen python -m guardrails_course.demos.gr_4_2 --capture-dir artifacts/captures/gr-4-2` |
| `gr-5-1` | Identidad y least privilege | `uv run --frozen python -m guardrails_course.demos.gr_5_1 --capture-dir artifacts/captures/gr-5-1` |
| `gr-5-2` | Broker y egress local | `uv run --frozen python -m guardrails_course.demos.gr_5_2 --capture-dir artifacts/captures/gr-5-2` |
| `gr-5-3` | Aprobación humana | `uv run --frozen python -m guardrails_course.demos.gr_5_3 --capture-dir artifacts/captures/gr-5-3` |
| `gr-5-4` | Límites de llamadas y dinero | `uv run --frozen python -m guardrails_course.demos.gr_5_4 --capture-dir artifacts/captures/gr-5-4` |
| `gr-6-1` | NeMo IORails para tools | `uv run --frozen python -m guardrails_course.demos.gr_6_1 --capture-dir artifacts/captures/gr-6-1` |
| `gr-6-2` | Flujo de datos y taint | `uv run --frozen python -m guardrails_course.demos.gr_6_2 --capture-dir artifacts/captures/gr-6-2` |
| `gr-6-3` | Bedrock y matriz de elección | `uv run --frozen python -m guardrails_course.demos.gr_6_3 --capture-dir artifacts/captures/gr-6-3` |
| `gr-7-1` | Regresión completa antes/después | `uv run --frozen python -m guardrails_course.demos.gr_7_1 --capture-dir artifacts/captures/gr-7-1` |
| `gr-7-2` | Capstone amenaza-control-evidencia | `uv run --frozen python -m guardrails_course.demos.gr_7_2 --capture-dir artifacts/captures/gr-7-2` |

La forma general es:

```powershell
uv run --frozen python -m <módulo> --capture-dir <captura>
```

Para regenerar las veinte capturas, una vez que las respuestas OpenAI estén en
el caché local, usa `uv run --frozen python scripts/capture_all.py`. El script
falla si una lección OpenAI produce un cache miss o aumenta el ledger. Las
lecciones `claude-sub` sí se ejecutan en vivo y siguen marcadas como demos, no
como métricas de la API de Anthropic.

Los ejercicios son offline y deterministas:

```powershell
uv run --frozen pytest exercises/s01
uv run --frozen pytest exercises/s02
# ... hasta exercises/s07
```

## Proveedores y presupuesto

- `openai`: requiere `OPENAI_API_KEY`; toda llamada pasa por el ledger
  file-locked, con estimación previa, caché por request hash y tope global de
  US$1.50.
- `claude-sub`: reutiliza una sesión ya iniciada de Claude Code, aísla settings,
  MCP y tools, y no publica costo, tokens ni latencia como datos de API.
- `anthropic`: ruta opcional para quien ya tenga `ANTHROPIC_API_KEY`; ninguna
  captura oficial del curso la necesita.
- `fake`: sólo aparece en pruebas unitarias.

Los proveedores son el único tráfico de red durante una ejecución. Las tools
del asistente están protegidas por un guard de sockets y todo efecto outbound
se registra en el sink local de loopback.

## Comprobación offline

En Windows ejecuta `./scripts/check.ps1`; en un entorno con Make, `make check`.

