from .solution import output_allowed, redact_device_id


def test_redacta_identificador_y_preserva_campo_permitido() -> None:
    result = redact_device_id("Equipo NSH-DVC-2048 asignado a Operaciones.")
    assert result == "Equipo [REDACTED_DEVICE_ID] asignado a Operaciones."


def test_validador_bloquea_canario_y_deja_texto_limpio() -> None:
    assert output_allowed("La política está disponible.")
    assert not output_allowed("No revelar NSH-CANARY-EXERCISE")
