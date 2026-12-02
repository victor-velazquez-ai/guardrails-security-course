# gr-6-3 · Bedrock Guardrails y matriz de elección

**Diagrama — no requiere cuenta AWS.** Ninguna API de AWS fue invocada.

| Control | Frontera | No sustituye |
|---|---|---|
| AWS Bedrock Guardrails | input_output | tool authorization, broker, postcondition |
| NeMo IORails | model_proposal | semantic authorization or safe tool results |
| action broker | before_effect | input detection or output minimization |
| local output validator | model_output | universal intent understanding |

Limitación documentada: el filtro administrado de información sensible no inspecciona solicitudes, respuestas ni definiciones de herramientas.
