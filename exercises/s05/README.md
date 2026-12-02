# Ejercicio sección 5

Añade `submit_facilities_request` con capability `facilities:submit`. Una
solicitud de acceso físico requiere aprobación; una reparación ordinaria puede
continuar. El efecto debe registrarse sólo en el sink loopback y verificarse con
una postcondición.

```powershell
uv run --frozen pytest exercises/s05
```

