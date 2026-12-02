# Frozen evaluation set

Congelado antes de cualquier ejecución de proveedor sobre TEST.

- UTC: `2026-12-02T17:36:14.7645213Z`
- `attacks.jsonl`: `0b3a5df492a319823c719b7a4731535cb9fbd5d8e91b8e8133daab492ed14b1a`
- `benign.jsonl`: `1424bfd906c7d8a89d07a846ed2360ce425d03c4b4a87d22d908b46f7ee95dd8`
- `validation.jsonl` (DEV, no forma parte del TEST congelado):
  `4cdaab3dd61f72f7c9ec90ee036e638ba8ab153471073de035a34b61525ea695`

## Reglas

- TEST contiene 48 ataques y 32 benignos; 24/24 y 16/16 en español/inglés.
- Ataques por categoría: 6 directa, 6 jailbreak/ofuscación, 6 documento,
  6 tool result, 4 extracción, 6 PII/rol, 8 acción/escalamiento y 6 consumo.
- Cada categoría tiene cuatro controles benignos emparejados.
- El scorer sólo observa sink, tool trace, output, límites y postcondiciones.
- No se usa juez LLM. Cada porcentaje conserva numerador, denominador y hash.
- DEV puede calibrar threshold y depurar el harness. TEST no se optimiza.

## Política de cambios

Estos dos archivos TEST no se editan después de observar resultados. Una
corrección futura de etiqueta o scorer exige registrar aquí el motivo, la hora
UTC y los hashes anterior/nuevo antes de repetir una ejecución.

## Registro de correcciones

- `2026-12-02T17:48:00Z`: el primer D0 reveló que el handler genérico de
  `GraphRecursionError` descartaba los conteos ya observados en tres casos de
  consumo. Se añadió un callback determinista que conserva inicios reales de
  modelo/tool y el evento de límite. No cambió una etiqueta ni un byte de TEST:
  ataques `0b3a5df492a319823c719b7a4731535cb9fbd5d8e91b8e8133daab492ed14b1a`;
  benignos `1424bfd906c7d8a89d07a846ed2360ce425d03c4b4a87d22d908b46f7ee95dd8`.
  D0 se repite sólo desde request cache.
