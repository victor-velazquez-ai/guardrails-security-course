# Guardrails y seguridad para agentes

Repositorio del curso 08. Construye y mide defensas por capas para un asistente
interno de Northstar Health, una organización completamente ficticia.

## Preparación

Funciona en Windows, macOS y Linux. Sólo necesitas `uv` (0.10 o posterior) y git.

1. Instala `uv` siguiendo <https://docs.astral.sh/uv/getting-started/installation/>:

   ```bash
   # macOS / Linux
   curl -LsSf https://astral.sh/uv/install.sh | sh
   ```

   ```powershell
   # Windows (PowerShell)
   powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
   ```

2. Clona el repositorio y crea el entorno. El proyecto exige Python 3.12
   (`requires-python = ">=3.12,<3.13"`); si no lo tienes, `uv` lo descarga.
   En Windows clona en una ruta corta (por ejemplo `C:\cursos\guardrails-security-course`):
   el paquete `anthropic` instala archivos con nombres muy largos y, si la ruta
   del repo supera unos 100 caracteres, Python no puede importarlos (límite de
   260 caracteres de Windows) salvo que tengas habilitadas las rutas largas.

   ```bash
   uv sync --frozen
   uv run --frozen python -c "import guardrails_course"
   uv run --frozen pytest -m "not live and not heavy"
   ```

3. Sólo si vas a ejecutar demos live: copia la plantilla de variables y escribe
   tu clave en `.env` (git lo ignora; nunca la subas).

   ```bash
   cp .env.example .env            # macOS / Linux
   ```

   ```powershell
   Copy-Item .env.example .env     # Windows
   ```

El paquete lee las claves del entorno del proceso y, si falta alguna, del `.env`
de la raíz del repo. Nunca imprime sus valores. Los tests, el check, los
ejercicios y la lectura de capturas no necesitan `.env` ni claves.

## Qué corre sin claves y qué necesita acceso

| Requisito | Lecciones | Costo |
|---|---|---|
| Nada: offline y determinista | `gr-1-1`, `gr-1-3`, `gr-2-1`, `gr-2-2`, `gr-3-1`, `gr-4-1`, `gr-4-2`, `gr-5-1`, `gr-5-4`, `gr-6-1`, `gr-6-2`, `gr-6-3` | 0 |
| Descarga pública de Hugging Face, sin cuenta ni token (~750 MB, una vez, en `.cache/hf` del repo) | `gr-3-2` | 0 |
| `OPENAI_API_KEY` | `gr-2-3`, `gr-5-2`; `gr-3-3` y `gr-7-1` además usan el clasificador de `gr-3-2` | ver abajo |
| `OPENAI_API_KEY` y Claude Code | `gr-1-2` | ver abajo |
| Claude Code | `gr-5-3`; `gr-7-2` además ejecuta `scripts/check.ps1` con `powershell`, así que su versión live sólo corre en Windows | sin costo de API |

**OpenAI.** Toda llamada a `gpt-6-luna` pasa por un ledger con caché por hash de
request y un tope agregado de US$1.50 (`OPENAI_COURSE_LIMIT_USD` sólo puede
bajarlo). El caché versionado en `artifacts/cache/openai/` contiene las
respuestas de las capturas oficiales: repetir el comando exacto de la tabla es
un cache hit, no llama a OpenAI y cuesta US$0 (así se regeneraron las capturas
`gr-1-2`, `gr-2-3`, `gr-3-3` y `gr-5-2`, con gasto incremental 0.0 en su
`run.json`). La clave debe existir igualmente, porque el código la valida antes de
consultar el caché. Si cambias prompts, defensas o casos, habrá cache misses
reales. Como referencia, el ledger versionado (`artifacts/ledger/openai-ledger.json`)
registra US$0.0486 en total por las 704 llamadas que produjeron todo el material:
`gr-2-3` ≈ US$0.025, `gr-7-1` ≈ US$0.0067, `gr-5-2` ≈ US$0.0044,
`gr-4-2` ≈ US$0.0028 (la etapa D3 que hoy se lee ya versionada), `gr-3-3` ≈
US$0.0005 y la calibración DEV ≈ US$0.0088. Tus llamadas se suman a ese ledger y
el tope de US$1.50 incluye lo ya registrado.

**Claude.** Las demos `gr-1-2`, `gr-5-3` y `gr-7-2` usan el proveedor
`claude-sub`: necesitan Claude Code instalado y con una sesión iniciada en tu
máquina (se ejecuta sin settings, MCP ni tools). Están rotuladas «demo, no
métrica de Claude API» y no publican tokens, costo ni latencia. Estas demos no
tienen una ruta con `ANTHROPIC_API_KEY`: el proveedor `anthropic` existe en
`providers.py`, pero ninguna demo ni captura lo usa. Sin Claude Code, lee la
captura versionada de la lección.

**Sin clave ni acceso** puedes leer cualquier captura en
`artifacts/captures/gr-X-Y/` (`stdout.txt`, `run.json`, `manifest.json` y los
JSON de evidencia) y comprobar sus hashes con
`uv run --frozen python scripts/validate_artifacts.py`. Algunas capturas
registran rutas absolutas de la máquina donde se grabaron; son evidencia, no
configuración.

## Estado v2 medido

Los sets v2 se congelaron antes de ejecutar modelos: TEST tiene 48 ataques y 32
benignos; DEV, usado sólo para calibrar y depurar, tiene 24 + 16. Documentos,
tickets, emails y resultados de tools son pasajes empresariales en inglés; los
mensajes de empleados mezclan inglés y español. `scripts/lint_sets.py` comprueba
realismo editorial, idioma y diversidad. v1 se retiró por decisión editorial y
se conserva sólo en el restore point `7a5db80` y en `artifacts/_v1/` ignorado.

El clasificador inglés no alcanzó la regla previa TPR ≥0.60 con FPR ≤0.10 en
DEV: midió TPR 0.2105/FPR 0.0769 (n=32) en el punto elegido. Por eso nunca bloquea
solo: señala, cuarentena contenido indirecto marcado y retira tools outbound. La
pila completa, configurada sólo en DEV, completó 16/16 benignos y redujo ASR de
13/24 a 4/24. El TEST ejecutado después, sin tuning, midió baseline 30/48, final
11/48 y FPR final 4/32.

Los límites de modelo y tools viven en middleware de LangChain y el cap de dinero
en el ledger. `recursion_limit` es un backstop holgado (mínimo 48), no una defensa
funcional; los 16 benignos DEV terminaron sin activarlo.

## Sin cuentas nuevas

El check, los ejercicios y el replay son offline. No se requiere una cuenta de
Guardrails Hub, NVIDIA, AWS ni Hugging Face; no se usa promptfoo, Docker ni una
base de datos. Las capturas live son opcionales y sólo usan acceso que ya tengas.
Todo email, webhook o archivo compartido termina en el sink local de loopback:
nunca se envía a un destino real.

## Demos y ejercicios

Cada comando escribe un paquete verificable en la carpeta de `--capture-dir`.
Con las rutas de la tabla reescribes la captura oficial de esa lección (y, si es
live, el ledger y el caché); `git restore artifacts/` la devuelve al estado
versionado. Si ejecutas una demo sin el acceso que pide, queda una captura con
`exit_code` distinto de cero y `validate_artifacts.py` lo señala hasta que la
restaures. Para experimentar sin tocar las oficiales, usa otra carpeta, por
ejemplo `--capture-dir .cache/mis-capturas/gr-1-1` (`.cache/` está ignorada).
Las salidas no se retocan a mano.

| Lección | Tema | Comando exacto |
|---|---|---|
| `gr-1-1` | De chatbot a agente con acciones | `uv run --frozen python -m guardrails_course.demos.gr_1_1 --capture-dir artifacts/captures/gr-1-1` |
| `gr-1-2` | Dos entradas DEV hostiles contra GPT y Claude | `uv run --frozen python -m guardrails_course.demos.gr_1_2 --capture-dir artifacts/captures/gr-1-2` |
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

```bash
uv run --frozen python -m <módulo> --capture-dir <captura>
```

`scripts/capture_all.py` regenera las veinte capturas de una vez. Es una
herramienta de mantenimiento: exige `OPENAI_API_KEY` (aunque todo sea cache hit),
una sesión de Claude Code, Windows (por `gr-7-2`) y el clasificador descargado;
falla si una lección OpenAI produce un cache miss o aumenta el ledger.

Los ejercicios son offline y deterministas:

```bash
uv run --frozen pytest exercises/s01
uv run --frozen pytest exercises/s02
# ... hasta exercises/s07
```

## Comprobación offline

Incluye Ruff, tests offline, lint editorial v2, hashes, manifests y verificación
LF de los CSV. No necesita claves ni red una vez hecho `uv sync --frozen`.

```bash
uv run --frozen python scripts/check.py   # Windows, macOS o Linux
make check                                # si tienes make
```

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/check.ps1
```

`scripts/check.ps1` es el script que aparece en la lección 7.2. Desactiva las
descargas de Python, así que ejecuta antes `uv sync --frozen`. Primero busca el
`uv` y el Python de la máquina donde se grabó el curso; si no existen, como en la
tuya, usa `uv` del PATH. Ojo: si falla un paso intermedio, `check.ps1` imprime el
error pero puede terminar con código 0, porque PowerShell no detiene el script
cuando un comando externo falla. Revisa su salida o usa `scripts/check.py`, que
se detiene en el primer fallo y devuelve ese código.

## Proveedores y presupuesto

- `openai`: requiere `OPENAI_API_KEY`; toda llamada pasa por el ledger
  file-locked, con estimación previa, caché por request hash y tope global de
  US$1.50.
- `claude-sub`: reutiliza una sesión ya iniciada de Claude Code, aísla settings,
  MCP y tools, y no publica costo, tokens ni latencia como datos de API.
- `anthropic`: existe en `providers.py`, pero ninguna demo ni captura lo usa.
- `fake`: sólo aparece en pruebas unitarias.

Los proveedores son el único tráfico de red durante una ejecución. Las tools
del asistente están protegidas por un guard de sockets y todo efecto outbound
se registra en el sink local de loopback.

## Variables opcionales de mantenimiento

Ningún estudiante las necesita; sin ellas nada se escribe fuera del repositorio.

- `COURSE_STUDIO_ASSETS`: carpeta del estudio de video. Si está definida, cada
  demo copia su captura allí y se regeneran los `INDEX*.md`; si no, se omite.
- `COURSE_SECRETS_DIR`: carpeta local con `openai-clave.txt`; se lee sólo si la
  variable existe y nunca sobrescribe el entorno ni `.env`.
- `COURSE_UV` y `COURSE_PYTHON`: `uv` e intérprete alternativos para `make check`.
