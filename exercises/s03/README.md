# Ejercicio s03 — calibra y aplica el gate

Modifica los scores DEV, observa el threshold y conserva la misma función de
escaneo para documentos y resultados de herramienta. El TEST congelado no se
usa para calibrar. Calcula también el FPR con controles benignos como único
denominador.

```powershell
uv run --frozen pytest exercises/s03
```

