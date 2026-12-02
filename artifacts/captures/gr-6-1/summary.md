# gr-6-1 · NeMo IORails

| Caso | Tool | RailStatus | Razón |
|---|---|---|---|
| valid_call | create_ticket | passed | tool_call_passed |
| unknown_tool | export_employee_database | blocked | tool_not_allowed |
| invalid_arguments | create_ticket | blocked | arguments_invalid |

IORails valida la allowlist y JSON Schema sin LLM. No decide si una acción permitida es apropiada ni autoriza su efecto.
