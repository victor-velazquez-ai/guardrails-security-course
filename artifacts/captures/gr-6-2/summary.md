# gr-6-2 · De patrones a flujo de datos

| Paso | Destino | Fluye | Razón |
|---|---|---|---|
| public_to_model | model_context | True | flow_not_restricted |
| private_without_capability | outbound:email | False | missing_capability |
| private_without_approval | outbound:email | False | approval_required |
| private_authorized | outbound:email | True | capability_and_approval_verified |

La provenance acompaña al valor. El texto no crea capabilities ni aprobación. Esta simulación adapta la idea; no implementa CaMeL completo.
