# Veracode Red Hat Maven SCA

> **Idioma:** [English](README.md) | Español

Veracode SCA Upload & Scan suele reportar CVEs en **JARs Maven de Red Hat** (`*.redhat-*`, Quarkus, Apache Camel, JBoss EAP, Keycloak/RHBK, AMQ, Data Grid) porque los asocia a versiones upstream que no reflejan los parches backport de Red Hat.

`script.py` valida cada hallazgo contra **Red Hat CSAF VEX** y **OSV.dev**, genera un reporte CSV listo para Excel y un plan JSON revisable, y puede publicar comentarios, proponer mitigaciones o aprobarlas en Veracode.

> Herramienta comunitaria, no soportada oficialmente por Veracode.

### Garantías de seguridad

- **Solo lectura por defecto:** Ejecutar `script.py` sin `--mode` nunca escribe ni modifica nada en Veracode.
- **Solo mitiga con evidencia exacta del JAR:** Únicamente mitiga backports confirmados de Red Hat (`RH_BACKPORT_FIXED`), versiones upstream mal catalogadas (`RH_MISCATALOGED_VERSION_FIXED`) o reglas explícitas en `--rules`. Las declaraciones de Red Hat a nivel de producto ("not affected") solo se reportan para revisión manual y nunca se mitigan automáticamente.
- **Nunca contradice a personas:** Nunca toca hallazgos `REJECTED` y solo aprueba propuestas creadas por esta misma herramienta (`[RH-VEX-AUTO]`).
- **Revisión en dos pasos:** Primero genera el plan en solo lectura, revisa el CSV y `*_plan.json` (cambia `"skip": true` en cualquier fila que quieras excluir) y luego ejecuta con `--from-plan`.

---

## Inicio rápido (3 pasos)

### 1. Instalar (Python 3.9+)

```bash
pip install --no-deps -r requirements.txt
```

*(`--no-deps` omite `httpie`, una dependencia de `veracode-api-signing` que esta herramienta no usa; `requirements.txt` ya incluye todo lo necesario.)*

### 2. Configurar credenciales de Veracode

Crea `~/.veracode/credentials` (`%USERPROFILE%\.veracode\credentials` en Windows):

```ini
[default]
veracode_api_key_id = TU_API_KEY_ID
veracode_api_key_secret = TU_API_KEY_SECRET
```

O usa variables de entorno:

```bash
# Linux / macOS
export VERACODE_API_KEY_ID="TU_API_KEY_ID"
export VERACODE_API_KEY_SECRET="TU_API_KEY_SECRET"
```

```powershell
# Windows PowerShell
$env:VERACODE_API_KEY_ID = "TU_API_KEY_ID"
$env:VERACODE_API_KEY_SECRET = "TU_API_KEY_SECRET"
```

### 3. Ejecutar una auditoría de solo lectura

```bash
# Opción 1: Revisar una sola aplicación (por nombre o GUID)
python script.py --app "Mi App" --include-non-matched --output audit.csv --excel-bom

# Opción 2: Revisar una lista de aplicaciones (un nombre o GUID por línea en apps.txt)
python script.py --apps-file apps.txt --include-non-matched --output audit.csv --excel-bom

# Opción 3: Revisar todas las aplicaciones de tu cuenta de Veracode
python script.py --output audit.csv --excel-bom
```

Esto genera tres archivos sin modificar nada en Veracode:

| Archivo generado | Para qué sirve |
|---|---|
| `audit.csv` | Ábrelo en Excel. Revisa `Matched`, `Classification`, `Evidence Source` y `Decision Summary`. |
| `audit_plan.json` | Plan de acciones a ejecutar. Pon `"skip": true` en cualquier ítem que quieras excluir. |
| `audit_reconciliation.csv` | Resumen por aplicación: estado del escaneo (`OK`, `NO_SCAN`, `FAILED`) y productos Red Hat detectados. |

---

## Aplicar mitigaciones o comentarios (elige tu flujo)

Después de revisar `audit.csv` y `audit_plan.json`, elige el flujo que se ajuste a los roles de tu equipo en Veracode:

### Flujo A: Revisión de dos personas (`propose` y luego `approve`)

Recomendado cuando una persona propone mitigaciones (`Reviewer` / `Security Lead`) y otra distinta las aprueba (`Mitigation Approver`):

```bash
# 1. El Reviewer propone mitigaciones False Positive (FP) desde el plan revisado
python script.py --mode propose --from-plan audit_plan.json --output propose.csv

# 2. El Approver previsualiza qué se aprobaría (solo lectura, no escribe nada)
python script.py --mode approve --dry-run --apps-file apps.txt --output approve_preview.csv

# 3. El Approver aplica las aprobaciones revisadas
python script.py --mode approve --from-plan approve_preview_plan.json --output approve.csv
```

### Flujo B: Proponer y aprobar en un solo paso

Úsalo si tus credenciales API tienen ambos permisos (`Results API` y `Mitigation API`):

```bash
python script.py --mode propose-and-approve --from-plan audit_plan.json --output mitigated.csv
```

### Flujo C: Solo publicar comentarios con evidencia (sin mitigar)

Agrega comentarios con la evidencia VEX/OSV en los hallazgos sin cambiar su estado de mitigación:

```bash
python script.py --mode comment --from-plan audit_plan.json --output comments.csv
```

> **Consejo para pruebas piloto:** En tu primera ejecución sobre muchas apps, agrega `--max-apps 5` en el escaneo de lectura y `--max-mutations 3` en tu primer comando de escritura.

---

## Requisitos y roles de Veracode

- **Tipo de escaneo:** Solo **Veracode SCA Upload & Scan** (`scan_type=SCA&sca_scan_mode=UPLOAD`). Los hallazgos por agente se omiten, y los que existen únicamente en un sandbox se reportan como `SANDBOX_ONLY` (Veracode aplica mitigaciones SCA a nivel de aplicación).
- **Acceso de red:** `api.veracode.{com,eu,us}`, `security.access.redhat.com` y `api.osv.dev` (soporta proxies corporativos con `HTTPS_PROXY`, `NO_PROXY` y `--ca-cert`).

| Modo | Rol de API requerido en Veracode (equivalente en UI) |
|---|---|
| `dry-run`, `comment`, `propose` | `Results API` (`Reviewer` o `Security Lead`) |
| `approve` | `Mitigation API` (`Mitigation Approver`) |
| `propose-and-approve` | Ambos: `Results API` y `Mitigation API` |

---

## Cómo interpretar la columna `Classification`

| Clasificación | ¿Se mitiga? | Significado claro |
|---|---|---|
| `RH_BACKPORT_FIXED` | **Sí** | Red Hat CSAF VEX confirma que este build del JAR (o uno anterior de la misma rama upstream) ya corrige el CVE. |
| `RH_MISCATALOGED_VERSION_FIXED` | **Sí** | Veracode asoció el JAR de Red Hat a una versión upstream antigua vulnerable, pero la versión upstream real del JAR ya está corregida según OSV. |
| `RULE_OVERRIDE` | **Sí** | Coincide con una regla habilitada en tu archivo `--rules`. |
| `RH_OLDER_BUILD` | No | Build vulnerable: Red Hat corrigió este CVE en un build más reciente (`RH Fixed Version` indica a cuál actualizar). |
| `CONFLICT_AFFECTED_IN_VEX` | No | Red Hat VEX marca este build o stream de producto como `known_affected` o `under_investigation`. No mitigar. |
| `RH_PRODUCT_NOT_AFFECTED` | No | Red Hat indica que su propio producto no está afectado (`vulnerable_code_not_present`). Revísalo manualmente para tu aplicación. |
| `RH_FIXED_OTHER_BUILD` | No | Existe un build corregido posterior, pero solo aparece en datos legacy `/vex/` o algún otro producto Red Hat sigue marcando la librería como afectada. Revisar manualmente. |
| `NOT_MATCHED` | No | Sin evidencia aplicable en Red Hat/OSV (todos los JARs upstream que no son de Red Hat quedan aquí salvo que aplique `--rules`). |
| `EVIDENCE_UNAVAILABLE` | No | No se pudo consultar Red Hat u OSV (error de red, timeout o `--offline` sin caché). Siempre se reporta y la ejecución termina con `1`. |
| `EVALUATION_ERROR` | No | Error inesperado al evaluar este hallazgo. Siempre se reporta y la ejecución termina con `1`. |

---

## Opciones más usadas

| Flag | Ejemplo | Qué hace |
|---|---|---|
| `--app` | `--app "Billing API"` o `--app 3fa85f64-...` | Evalúa una o varias aplicaciones por nombre o GUID (separados por comas, detección automática). |
| `--apps-file` | `--apps-file apps.txt` | Lee nombres o GUIDs desde un archivo (uno por línea; acepta comentarios con `#`). |
| `--mode` | `--mode propose` | `dry-run` (por defecto), `comment`, `propose`, `approve` o `propose-and-approve`. |
| `--dry-run` | `--mode approve --dry-run` | Previsualiza cualquier modo de escritura (`WOULD_APPROVE`, `WOULD_FP`, etc.) sin escribir en Veracode. |
| `--from-plan` | `--from-plan audit_plan.json` | Ejecuta únicamente los ítems aprobados de un plan JSON (revalidando todo en vivo antes de escribir). |
| `--mitigation-action` | `--mitigation-action BYENV` | Tipo de mitigación para propose/approve: `FP` (por defecto), `BYENV`, `BYDESIGN`, `ACCEPTRISK`. |
| `--include-non-matched` | `--include-non-matched` | Incluye también los hallazgos no mitigados en el CSV (útil para auditorías completas). |
| `--violates-policy` | `--violates-policy` | Evalúa solo hallazgos que incumplen la política de seguridad. |
| `--severity-gte` | `--severity-gte 4` | Severidad mínima (`0` Info a `5` Very High; `4` = High o superior). |
| `--output` / `--excel-bom` | `--output audit.csv --excel-bom` | Define el archivo CSV de salida y añade BOM UTF-8 para abrir acentos sin problemas en Excel. |
| `--cpe-prefix` | `--cpe-prefix cpe:/a:redhat:quarkus:3.20` | Fija manualmente el stream de producto Red Hat si no hay acceso al SBOM (repetible). |
| `--max-apps` / `--max-mutations` | `--max-apps 5 --max-mutations 3` | Limita cuántas aplicaciones o escrituras POST se procesan en una corrida. |
| `--ca-cert` | `--ca-cert corp-root-ca.pem` | Certificado CA en formato PEM para proxies corporativos con inspección TLS (ej. Zscaler). |

---

## Solución rápida de problemas

| Problema | Solución |
|---|---|
| `Veracode credentials not found` | Configura `VERACODE_API_KEY_ID` / `VERACODE_API_KEY_SECRET` o crea `~/.veracode/credentials`. |
| `401` / `403` al iniciar o al escribir | Verifica los roles en [Requisitos y roles de Veracode](#requisitos-y-roles-de-veracode). Si es `401`, revisa la hora del reloj del equipo (las firmas HMAC caducan en pocos minutos). |
| Muchas filas `EVIDENCE_UNAVAILABLE` | No hubo conexión con Red Hat u OSV. Revisa tu proxy / `--ca-cert` y vuelve a ejecutar (los errores no se guardan en caché). |
| No detecta el producto en una app Quarkus/EAP | Habilita el acceso al SBOM o fija el stream con `--cpe-prefix cpe:/a:redhat:quarkus:3.20`. |
| `PROPOSED_BY_OTHER` al aprobar | Otra persona propuso esa mitigación; revísala y apruébala desde la interfaz web de Veracode si corresponde. |
| `FAILED_UNKNOWN` | La conexión se cortó después de enviar un POST. Revisa el hallazgo en Veracode antes de reintentar. |

---

<details>
<summary><strong>Referencia completa de línea de comandos (todos los flags)</strong></summary>

### Modos y escrituras

| Flag | Por defecto | Efecto |
|---|---|---|
| `--mode MODE` | `dry-run` | `dry-run`, `comment`, `propose`, `approve`, `propose-and-approve`. |
| `--dry-run` | off | Previsualiza cualquier `--mode` (`WOULD_COMMENT`, `WOULD_FP`, `WOULD_APPROVE`, `WOULD_FP+APPROVE`) sin escribir en Veracode. |
| `--from-plan FILE` | - | Ejecuta `--mode` sobre un `*_plan.json` revisado. |
| `--mitigation-action ACTION` | `FP` | `FP`, `BYENV`, `BYDESIGN`, `ACCEPTRISK`. |
| `--max-mutations N` | - | Límite de peticiones POST por ejecución (`propose-and-approve` envía 2 POSTs por hallazgo, mínimo `2`). |
| `--force` | off | Rehace omisiones `ALREADY_*` en `dry-run` / `comment` / `propose`. Nunca anula `REJECTED`, `PROPOSED_BY_OTHER` ni `ANNOTATIONS_FETCH_FAILED`. |
| `--comment-prefix TEXT` | `""` | Prefijo personalizado después de `[RH-VEX-AUTO]` (ej. un ticket de Jira/ServiceNow). |

### Alcance y filtros

| Flag | Por defecto | Efecto |
|---|---|---|
| `--app APPS` | - | Nombres de aplicaciones o GUIDs separados por comas (detección automática). |
| `--app-name NAMES` | - | Nombres exactos de aplicaciones separados por comas, sin distinguir mayúsculas. |
| `--app-guid GUID` | - | Un GUID de aplicación. |
| `--apps-file FILE` | - | Un nombre o GUID por línea (UTF-8 o UTF-16 con BOM). Las apps no encontradas se listan y la ejecución termina con `1`. |
| `--max-apps N` | - | Limita el número de aplicaciones procesadas. |
| `--include-sandbox` | off | También lee hallazgos de sandboxes (nunca se escriben; quedan como `SANDBOX_ONLY`). |
| `--include-closed` | off | Incluye hallazgos `CLOSED`. |
| `--violates-policy` | off | Solo evalúa hallazgos que incumplen la política. |
| `--severity-gte {0..5}` | - | Severidad mínima (`0` Info a `5` Very High). |
| `--cve CVES` | - | IDs de CVE separados por comas (ej. `CVE-2024-2700,CVE-2025-55163`). |
| `--redhat-jars-only` | off | Omite JARs que no son de Red Hat (de todos modos quedan `NOT_MATCHED` salvo que aplique `--rules`). |
| `--no-sbom` | off | No consulta el SBOM CycloneDX de la aplicación para detectar productos. |
| `--require-quarkus-app` | off | Solo actúa en aplicaciones que contienen al menos un JAR de Quarkus. |
| `--include-non-matched` | off | Añade al CSV las filas no mitigadas (`EVIDENCE_UNAVAILABLE` y `EVALUATION_ERROR` siempre se incluyen). |

*Nota:* `--app`, `--app-name`, `--app-guid` y `--apps-file` son mutuamente excluyentes; valores vacíos terminan con código `2`. Usa `--apps-file` si el nombre de una aplicación contiene comas.

### Evidencia, salida y conexión

| Flag | Por defecto | Efecto |
|---|---|---|
| `--rules FILE` | - | Reglas personalizadas y `maven_group_overrides` (ver [rules.example.json](rules.example.json)). JSON, claves, regex o CPEs inválidos terminan con `2`. |
| `--cpe-prefix CPE` | auto | Fija streams de producto, ej. `cpe:/a:redhat:quarkus:3.20` (repetible). Un CPE solo con versión mayor como `quarkus:3` únicamente bloquea o reporta conflictos. |
| `--no-legacy-vex` | off | Consulta solo `/vex-feed/` y desactiva el respaldo en `/vex/`. |
| `--cache-dir DIR` | por usuario | Directorio de caché para VEX/OSV y `commented_ledger.json` (`%LOCALAPPDATA%\veracode-rh-maven-sca` en Windows, `$XDG_CACHE_HOME` o `~/.cache/veracode-rh-maven-sca` en otros sistemas). |
| `--cache-ttl SECONDS` | `86400` | TTL de caché de OSV (`0` = no expira). Los VEX se revalidan con ETag/Last-Modified en cada corrida; un 404 se recuerda 6 horas. |
| `--offline` | off | Usa solo caché y `--rules`; lo no cacheado queda como `EVIDENCE_UNAVAILABLE`. |
| `--output FILE` | `veracode_redhat_sca_report.csv` | Ruta del reporte CSV principal. |
| `--plan-json FILE` | `<output>_plan.json` | Ruta del plan JSON (con `--from-plan`, por defecto `<output>_<mode>_executed_plan.json`). |
| `--excel-bom` | off | Añade BOM UTF-8 para Microsoft Excel. |
| `--raw-cells` | off | Desactiva la neutralización de fórmulas de hoja de cálculo (`=`, `+`, `-`, `@`). |
| `--profile NAME` | `default` | Perfil dentro de `~/.veracode/credentials`. |
| `--api-base URL` | auto | Sobrescribe la URL base de la API de Veracode (por defecto se detecta por el prefijo del API ID o `VERACODE_API_BASE`). |
| `--rate-limit RPS` | `3.5` | Máximo de peticiones por segundo a Veracode entre todos los workers. |
| `--max-workers N` | `6` | Aplicaciones procesadas en paralelo (`>= 1`). |
| `--page-size N` | `500` | Tamaño de página en Veracode (`1` a `500`). |
| `--ca-cert FILE` | - | Bundle CA en formato PEM para proxies con inspección TLS. |
| `--version` | - | Muestra la versión y termina. |

</details>

<details>
<summary><strong>Referencia técnica (arquitectura, reglas de escritura, cambios del feed de Red Hat, códigos de salida y seguridad)</strong></summary>

### Arquitectura y flujo de peticiones

```mermaid
flowchart LR
  A["APIs de Veracode<br/>Findings v2 + SBOM<br/>+ SCA Annotations"] --> B["Análisis de JARs +<br/>detección de productos<br/>Red Hat"]
  B --> C["Evidencia<br/>Red Hat CSAF VEX<br/>+ OSV.dev"]
  C --> D["Dry run<br/>CSV + plan.json<br/>+ CSV de reconciliación"]
  D --> E["Revisión de plan.json"]
  E --> F["--from-plan<br/>comment / propose / approve"]
```

1. **Autenticación:** Lee variables de entorno (`VERACODE_API_KEY_ID` / `VERACODE_API_KEY_SECRET` o `VERACODE_API_ID` / `VERACODE_API_KEY`) o `~/.veracode/credentials`, detecta la región (`api.veracode.com`, `.eu`, `.us`) y valida identidad con `GET /api/authn/v2/principal` (con respaldo en `/api/authn/v2/users/self`).
2. **Lecturas por aplicación:** Consulta anotaciones existentes (`/srcclr/v3/applications/{guid}/sca_annotations`), el SBOM CycloneDX (`/srcclr/sbom/v1/targets/{guid}/cyclonedx?type=application`) para detectar el stream del producto Red Hat y los hallazgos SCA Upload (`/appsec/v2/applications/{guid}/findings?scan_type=SCA&sca_scan_mode=UPLOAD`). Si falla la lectura de anotaciones o del SBOM, se bloquean las escrituras en esa app (`ANNOTATIONS_FETCH_FAILED` / `SBOM_FETCH_FAILED`).
3. **Coincidencia de JARs y streams:** Separa sufijos de build Red Hat (`.redhat-N`, `-redhat-N`, `.SP1-redhat-N`, `.fuse-X-redhat-N`, `.jbossorg-N`, `.eap-X`) conservando cualquier classifier Maven (`-linux-x86_64`, `-osx-aarch64`, `-jdk17`, `-uber`). Exige coincidencia exacta de `artifactId`, `groupId` (cuando se conoce), tipo de PURL (`jar` o ausente), classifier y stream canónico de producto (`camel_quarkus` equivale a `apache_camel_quarkus`; `camel_spring_boot` equivale a `apache_camel_spring_boot`; una app `quarkus:3.20` también satisface una entrada VEX mayor `quarkus:3`, pero nunca `quarkus:3.15`).
4. **Cambios en el feed de Red Hat (desde 2026-12-15):** Red Hat retiró varios productos de middleware (Quarkus, EAP, Camel, Fuse, AMQ, Data Grid, RHBK) de `/vex-feed/`, manteniéndolos en `/vex/`. Cuando `/vex-feed/` no da coincidencia u omite el stream de middleware de la app, la herramienta consulta `/vex/` para builds `fixed` exactos y bloqueos `known_affected` / `under_investigation` (`CONFLICT_AFFECTED_IN_VEX`), ignora los manifiestos `known_not_affected` legacy y nunca mitiga un build *posterior* usando solo datos legacy (`RH_FIXED_OTHER_BUILD`).
5. **Caché y límites de tasa:** Los documentos VEX se guardan en disco como índices Maven compactos y se revalidan con `ETag`/`Last-Modified` en cada corrida (los `404` se recuerdan 6 horas). OSV se consulta mediante `POST /v1/querybatch` con respaldo en `/v1/query`. Cada host externo se limita a 5 req/s, respeta `Retry-After` y aplica enfriamiento automático tras fallos consecutivos.

### Reglas de omisión en escritura

| Situación | `dry-run` / `comment` / `propose` | `approve` / `propose-and-approve` | ¿Lo anula `--force`? |
|---|---|---|---|
| Ya aceptado | `ALREADY_ACCEPTED` | `ALREADY_ACCEPTED` | Solo en `dry-run` / `comment` / `propose` |
| Ya propuesto | `ALREADY_PROPOSED` (`propose`, `dry-run`) | Se aprueba solo si la propuesta es de esta herramienta (`[RH-VEX-AUTO]`) | Solo en `propose` / `dry-run` |
| Aún no propuesto | - | `NOT_PROPOSED` (`approve`); `propose-and-approve` propone primero | - |
| Ya comentado (ledger local) | `ALREADY_COMMENTED` (`comment`) | - | Sí |
| Rechazado por un aprobador | `REJECTED_BY_APPROVER` | `REJECTED_BY_APPROVER` | **No** |
| Propuesto por otra persona / otra razón | - | `PROPOSED_BY_OTHER` / `PROPOSED_REASON_MISMATCH` | **No** |
| Falló la lectura de anotaciones | `ANNOTATIONS_FETCH_FAILED` | `ANNOTATIONS_FETCH_FAILED` | **No** |
| Hallazgo solo en un sandbox | `SANDBOX_ONLY` | `SANDBOX_ONLY` | **No** |

`--from-plan` ejecuta solo ítems con acción planificada, sin `skip_reason` y con `"skip": false` (booleano JSON). Cada ítem se vuelve a comprobar en vivo (`FINDING_GONE`, `EVIDENCE_CHANGED`) y el comentario se regenera con la evidencia actual. Los POSTs nunca se reintentan tras errores 5xx o timeouts (para evitar duplicados) y se detienen tras 5 fallos seguidos (`NOT_ATTEMPTED`).

### Códigos de salida

| Código | Significado |
|---|---|
| `0` | Completado sin errores: todas las apps seleccionadas se leyeron, evaluaron y (en modos de escritura) actualizaron. |
| `1` | Requiere atención: error de autenticación/API, app solicitada no encontrada, fallo al leer SBOM/anotaciones, filas `EVIDENCE_UNAVAILABLE` / `EVALUATION_ERROR`, escritura fallida o filtros `--from-plan` sin coincidencias. Los archivos de salida se escriben igual. |
| `2` | Uso inválido de CLI o archivo de entrada inválido (se valida antes de hacer peticiones; no se escribe nada en Veracode). |
| `130` | Interrumpido (`Ctrl+C` o `SIGTERM`). Se escriben salidas parciales de forma atómica. |

### Limitaciones y seguridad

- Solo los builds de Red Hat (`*.redhat-*`, etc.) se evalúan contra VEX/OSV; los JARs upstream empaquetados requieren una regla explícita en `--rules`.
- Se asume que un build posterior de Red Hat en la misma rama upstream conserva los backports previos (confianza `MEDIUM`) cuando la librería sigue activa en `/vex-feed/` y ningún producto la reporta afectada.
- `--mode comment` registra los comentarios en `<cache_dir>/commented_ledger.json`; comparte `--cache-dir` entre equipos o usa `propose` (que Veracode registra directamente).
- Las credenciales nunca se guardan en CSVs, planes ni caché. Los GUIDs, CVEs e IDs de OSV se validan estrictamente antes de construir URLs, TLS siempre se verifica, las fórmulas en celdas CSV se neutralizan por defecto y los archivos se escriben de forma atómica (creando una copia con marca de tiempo si el archivo está abierto en Excel).

</details>
