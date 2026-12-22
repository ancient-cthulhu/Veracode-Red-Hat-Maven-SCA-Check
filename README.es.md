# Veracode Red Hat Maven SCA

> **Idioma:** [English](README.md) | Español

`script.py` hace el triaje de hallazgos de **Veracode SCA Upload & Scan** en **builds Maven de Red Hat** (Red Hat build of Quarkus, Apache Camel, JBoss EAP, Keycloak/RHBK, AMQ, Data Grid y runtimes relacionados). Para cada hallazgo en un JAR `*.redhat-*` consulta el **feed CSAF VEX de Red Hat** y **OSV.dev**, genera un reporte de solo lectura y un plan de acción revisable, y puede publicar comentarios con evidencia o mitigaciones mediante la API REST de SCA Annotations de Veracode.

> Herramienta comunitaria, no soportada oficialmente por Veracode.

- **Solo mitiga con evidencia sobre el JAR exacto.** Un build `fixed` de Red Hat igual o anterior al build del JAR en la misma versión upstream, o OSV mostrando que Veracode asoció otra versión upstream. Las declaraciones "not affected" de Red Hat describen sus propios productos, así que se reportan para revisión y nunca se mitigan.
- **Nunca contradice a una persona.** Solo aprueba propuestas hechas por la propia herramienta (marcador `[RH-VEX-AUTO]` y la misma razón). Nunca toca un hallazgo rechazado, y `--force` no cambia ninguna de las dos reglas.
- **Escrituras en dos fases.** El plan de `dry-run` muestra exactamente lo que haría una ejecución de escritura. `--from-plan` ejecuta solo los ítems revisados y vuelve a comprobar cada uno en vivo antes de escribir.
- **Los fallos se ven.** Una app que falla, una caída de las fuentes de evidencia o una escritura fallida se reportan por fila, los archivos se escriben igual y la ejecución termina con código `1`.

-----

## Antes de ejecutar

1. **Solo SCA Upload & Scan.** Los hallazgos se leen con `scan_type=SCA&sca_scan_mode=UPLOAD`. Los hallazgos de agente se omiten.
2. **Las anotaciones son a nivel de aplicación**, por `(component_id, cve_name)`. Con `--include-sandbox`, los hallazgos que solo existen en un sandbox se reportan pero nunca se escriben (`SANDBOX_ONLY`); Veracode no permite mitigar SCA en sandboxes.
3. **Revisa antes de escribir.** Ejecuta `--mode dry-run`, revisa el CSV y `*_plan.json` (pon `"skip": true` para excluir un ítem) y luego ejecuta el modo de escritura con `--from-plan`.
4. **Roles.** Leer, `comment` y `propose` requieren `Results API` (UI: `Reviewer` / `Security Lead`). `approve` requiere `Mitigation API` (UI: `Mitigation Approver`). `propose-and-approve` requiere ambos.
5. **Detección de producto.** La herramienta lee el SBOM CycloneDX de la app para identificar el producto Red Hat y su versión menor (ej. `cpe:/a:redhat:quarkus:3.20`), aunque los JARs del framework no tengan CVEs. Sin acceso al SBOM (HTTP 403/404) usa los hallazgos; `--cpe-prefix` fija el stream.
6. **Haz un piloto.** Prueba `--max-apps 5` en dry-run y luego `--max-mutations 3` en un modo de escritura.

-----

## Instalación

```bash
pip install --no-deps -r requirements.txt
```

Python 3.9+. `--no-deps` evita instalar `httpie`, que `veracode-api-signing` declara pero esta herramienta no usa; `requirements.txt` lista todos los paquetes necesarios.

Red: `api.veracode.{com,eu,us}`, `security.access.redhat.com` y `api.osv.dev` (OSV solo se consulta para un build de Red Hat cuya versión en Veracode difiere de su versión upstream).

-----

## Inicio rápido

```bash
# Credenciales: ~/.veracode/credentials o variables de entorno
export VERACODE_API_KEY_ID="tu_api_id"
export VERACODE_API_KEY_SECRET="tu_api_secret"

# 1. Ejecución de solo lectura: genera rh_audit.csv, rh_audit_plan.json, rh_audit_reconciliation.csv
python script.py --apps-file apps.txt --include-non-matched --output rh_audit.csv --excel-bom

# 2. Piloto de comentarios sobre el plan revisado
python script.py --mode comment --from-plan rh_audit_plan.json --max-mutations 3 --output rh_comment_pilot.csv

# 3. Proponer mitigaciones FP sobre el plan revisado
python script.py --mode propose --mitigation-action FP --from-plan rh_audit_plan.json --output rh_propose.csv

# 4. Previsualizar aprobaciones en solo lectura antes de aprobar (Mitigation Approver)
python script.py --mode approve --dry-run --output rh_approve_preview.csv

# 5. Aprobar las propuestas de la herramienta sobre el plan revisado
python script.py --mode approve --from-plan rh_approve_preview_plan.json --output rh_approve.csv
```

`apps.txt` tiene un nombre o GUID de aplicación por línea (se permiten comentarios `#`; UTF-8 o UTF-16 con BOM). Todos los modos funcionan también en vivo sin `--from-plan`, incluido `propose-and-approve` (FP y luego APPROVE).

-----

## Cómo funciona

```mermaid
flowchart LR
  A["APIs de Veracode<br/>Findings v2 + SBOM<br/>+ SCA Annotations"] --> B["Análisis de JARs +<br/>detección de productos<br/>Red Hat"]
  B --> C["Evidencia<br/>feed CSAF VEX de Red Hat<br/>+ OSV.dev"]
  C --> D["Dry run<br/>CSV + plan.json<br/>+ CSV de reconciliación"]
  D --> E["Revisión de plan.json"]
  E --> F["--from-plan<br/>comment / propose / approve"]
```

1. **Inicio:** resuelve las credenciales, elige la región según el prefijo del API ID (igual que `veracode-api-signing`) y valida las credenciales con `GET /api/authn/v2/principal`.
2. **Por aplicación:**
   - `GET /srcclr/v3/applications/{guid}/sca_annotations`: propuestas, aprobaciones y rechazos existentes. Si falla, la app no recibe escrituras (`ANNOTATIONS_FETCH_FAILED`), con o sin `--force`.
   - `GET /srcclr/sbom/v1/targets/{guid}/cyclonedx?type=application`: streams de producto Red Hat (salvo con `--no-sbom`).
   - `GET /appsec/v2/applications/{guid}/findings?scan_type=SCA&sca_scan_mode=UPLOAD` (y sandboxes con `--include-sandbox`).
3. **Análisis de JARs:** separa el sufijo Red Hat desde el final de la versión (`.redhat-N`, `-redhat-N`, `.SP1-redhat-N`, `.fuse-X-redhat-N`, `.jbossorg-N`, `.eap-X`) y conserva cualquier classifier Maven posterior (como `-linux-x86_64`, `-osx-aarch64`, `-jdk17` o `-uber`). El groupId sale de la ruta del componente, de `maven_group_overrides`, del documento VEX o de OSV.
4. **Evidencia:** ver [Clasificaciones](#clasificaciones). Los documentos VEX se guardan en caché como índices Maven compactos y se revalidan en cada ejecución con ETag/Last-Modified; un 404 se recuerda 6 horas. Los errores nunca se guardan en caché. Cada host de Red Hat / OSV recibe como máximo 5 peticiones/s, se respeta `Retry-After` (hasta 60 s; un valor mayor pausa ese host) y tras 5 fallos seguidos el host se pausa 60 s (se duplica, máximo 600 s) y luego se reintenta.
5. **Escrituras:** `POST /srcclr/v3/applications/{guid}/sca_annotations`, deduplicado por `(app, componente, CVE)`. Un POST no se reintenta tras un 5xx o un timeout (el reintento podría duplicar la escritura); solo se reintenta ante 429 y errores de conexión. Las escrituras nunca siguen redirecciones. Si falla la lectura del SBOM (5xx, HTML, forma inesperada), la app no recibe escrituras (`SBOM_FETCH_FAILED`).
6. **Salidas:** el CSV, el plan y el CSV de reconciliación se escriben de forma atómica, también tras fallos, Ctrl-C y SIGTERM, y también cuando la ejecución se detiene antes de procesar apps (credenciales, conectividad, lista de aplicaciones): el CSV de reconciliación tiene entonces una fila `FAILED` / `INTERRUPTED`.

-----

## Clasificaciones

| Clasificación | ¿Se mitiga? | Significado |
|---|---|---|
| `RH_BACKPORT_FIXED` | Sí | El VEX de Red Hat lista este build exacto como `fixed` (confianza HIGH). También cuenta un build posterior de la misma versión upstream y familia de build si el feed VEX todavía lista la librería y ningún producto Red Hat la lista como afectada, o si el fix está en la versión menor del producto de la app (confianza MEDIUM). |
| `RH_MISCATALOGED_VERSION_FIXED` | Sí | Solo builds de Red Hat. La versión de Veracode está afectada según OSV, la versión upstream real del JAR no, y Red Hat no tuvo que publicar un build más nuevo de esa versión upstream. |
| `RULE_OVERRIDE` | Sí | Una entrada habilitada en `--rules`. |
| `RH_PRODUCT_NOT_AFFECTED` | No | Red Hat indica que la versión menor del producto de la app no está afectada (`vulnerable_code_not_present`). Es una declaración sobre el producto de Red Hat, no sobre tu uso del JAR: revísala. |
| `RH_FIXED_OTHER_BUILD` | No | Existe un build posterior de la misma versión upstream, pero otro producto todavía lista la librería como afectada, o el build corregido solo está en los datos legacy de `/vex/`. |
| `RH_OLDER_BUILD` | No | Red Hat corrigió esta versión upstream en un build posterior; `RH Fixed Version` es el objetivo de actualización. |
| `CONFLICT_AFFECTED_IN_VEX` | No | Red Hat lista la librería como `known_affected` / `under_investigation` para el producto de la app (en el feed, o en el documento legacy de `/vex/` cuando el feed ya no la lista). |
| `EVIDENCE_UNAVAILABLE` | No | Falló Red Hat u OSV (5xx, timeout, 403/429, JSON inválido o `--offline` sin caché). Siempre se reporta; la ejecución termina con `1`. |
| `EVALUATION_ERROR` | No | Error inesperado en este hallazgo. Siempre se reporta; la ejecución termina con `1`. |
| `NOT_MATCHED` | No | Sin evidencia utilizable. Los JARs que no son de Red Hat siempre terminan aquí salvo que aplique una regla: la versión de Veracode, basada en hash, prevalece sobre un nombre de archivo. |

**Fuentes de evidencia:** el feed VEX GA de Red Hat `security.access.redhat.com/data/csaf/v2/vex-feed/{año}/cve-YYYY-NNNN.json`. Si el feed no da coincidencia, se leen los documentos obsoletos de `/vex/` para las entradas `fixed` y `known_affected` / `under_investigation`; sus manifiestos `known_not_affected` nunca se usan. `--no-legacy-vex` lo desactiva. En OSV, los alias GHSA del registro del CVE dan el paquete Maven y `POST /v1/querybatch` (con respaldo en `/v1/query`) compara las versiones.

**Cambios en el feed de Red Hat (desde el 2026-12-15):** Red Hat está quitando los productos de middleware (EAP, Quarkus, Camel, Fuse, AMQ, Data Grid, RH-SSO/RHBK y otros) de `/vex-feed/`; los documentos que solo tenían middleware se borran. Los documentos legacy de `/vex/` todavía los tienen. Por eso la herramienta:
- nunca mitiga un build posterior con datos que solo están en legacy (`RH_FIXED_OTHER_BUILD`);
- reporta las declaraciones legacy `known_affected` / `under_investigation` como `CONFLICT_AFFECTED_IN_VEX`;
- busca el groupId para OSV en el documento legacy, luego en los advisories OSV del CVE y luego en `maven_group_overrides` y en el archivo incluido `rh_maven_sca/data/redhat_group_map.json` (artifactIds con un único groupId en los datos legacy de Red Hat; tus overrides ganan). Un grupo equivocado no da coincidencia en OSV, nunca una mitigación.

**Reglas de coincidencia:** el artifactId debe ser igual, el groupId debe ser igual cuando ambos se conocen, el `type` del purl debe ser `jar` (o no estar) y los classifiers deben coincidir. Los productos se comparan por nombre canónico de Red Hat (`camel_quarkus` y `apache_camel_quarkus` se agrupan, igual que `camel_spring_boot` y `apache_camel_spring_boot`) y versión menor (`quarkus:3.20` no es `quarkus:3.15`, mientras que una app `quarkus:3.20` también satisface una entrada VEX de versión mayor `quarkus:3`; `apache_camel` no es `apache_camel_quarkus`). En `--rules`, los campos opcionales `group_id` y `cpe` restringen una regla al artefacto y al stream detectado o fijado.

-----

## Reglas de escritura

| Situación | `dry-run` / `comment` / `propose` | `approve` / `propose-and-approve` | ¿Lo anula `--force`? |
|---|---|---|---|
| Hallazgo ya aceptado | `ALREADY_ACCEPTED` | `ALREADY_ACCEPTED` | Solo en `dry-run` / `comment` / `propose` |
| Ya propuesto | `ALREADY_PROPOSED` (`propose`, `dry-run`) | Se aprueba solo si la propuesta es de esta herramienta | Solo en `propose` / `dry-run` |
| Aún no propuesto | - | `NOT_PROPOSED` (`approve`); `propose-and-approve` propone primero | - |
| Ya comentado (ledger) | `ALREADY_COMMENTED` (`comment`) | - | Sí |
| Rechazado por un aprobador | `REJECTED_BY_APPROVER` | `REJECTED_BY_APPROVER` | **No** |
| Propuesta de otra persona / otra razón | - | `PROPOSED_BY_OTHER` / `PROPOSED_REASON_MISMATCH` | **No** |
| Falló la lectura de anotaciones | `ANNOTATIONS_FETCH_FAILED` | `ANNOTATIONS_FETCH_FAILED` | **No** |
| Hallazgo solo en un sandbox | `SANDBOX_ONLY` | `SANDBOX_ONLY` | **No** |

`--from-plan` ejecuta solo los ítems con una acción planificada, sin `skip_reason` y con `"skip": false`. `skip` debe ser un booleano JSON; si no, la ejecución termina con `2` antes de cualquier petición. El plan guarda su `--mitigation-action` y sus filtros; usar otra acción termina con `2`. Cada ítem se vuelve a comprobar en vivo (`FINDING_GONE`, `EVIDENCE_CHANGED`) y el comentario se regenera con la evidencia actual, así que los cambios al texto del comentario en el plan se ignoran.

`--max-mutations` cuenta POSTs (`propose-and-approve` usa 2 por hallazgo, así que necesita al menos 2). La fase de escritura se detiene tras 5 POSTs fallidos seguidos; las filas restantes quedan `NOT_ATTEMPTED`. Un POST que falla después de enviarse, o que recibe una respuesta 3xx o un 2xx que no es JSON, queda `FAILED_UNKNOWN`: puede haberse aplicado, así que revisa Veracode antes de volver a ejecutar. Un POST correcto muestra el resultado de Veracode en `Execution Detail`, ej. `FP:state_changed=True,status=PROPOSED`.

El historial de anotaciones se lee de más reciente a más antiguo. Una propuesta cuenta como propia solo si es la más reciente y lleva el marcador `[RH-VEX-AUTO]`; si las marcas de tiempo no permiten saber el orden, todas las propuestas candidatas deben llevar el marcador. Los hallazgos sin CVE (`SRCCLR-SID-*`) nunca se anotan.

-----

## Credenciales

Primero variables de entorno, luego `~/.veracode/credentials` (`[default]` o `--profile`):

```ini
[default]
veracode_api_key_id = YOUR_API_KEY_ID
veracode_api_key_secret = YOUR_API_KEY_SECRET
```

| Variable | Uso |
|---|---|
| `VERACODE_API_KEY_ID` / `VERACODE_API_KEY_SECRET` | Credenciales HMAC (también se aceptan `VERACODE_API_ID` / `VERACODE_API_KEY`). |
| `VERACODE_API_BASE` | Reemplaza la URL base de la API (por defecto: según el prefijo del API ID; un prefijo desconocido termina con `2`). |

-----

## Referencia de línea de comandos

### Modos y escrituras

| Flag | Por defecto | Efecto |
|---|---|---|
| `--mode MODE` | `dry-run` | `dry-run`, `comment`, `propose`, `approve`, `propose-and-approve`. |
| `--dry-run` | off | Previsualiza cualquier `--mode` (`WOULD_COMMENT`, `WOULD_FP`, `WOULD_APPROVE`, `WOULD_FP+APPROVE`) sin escribir en Veracode. |
| `--from-plan FILE` | - | Ejecuta `--mode` sobre un `*_plan.json` revisado (ver [Reglas de escritura](#reglas-de-escritura)). |
| `--mitigation-action ACTION` | `FP` | `FP`, `BYENV`, `BYDESIGN`, `ACCEPTRISK`. |
| `--max-mutations N` | - | Límite de peticiones POST por ejecución. |
| `--force` | off | Rehace las omisiones `ALREADY_*` en `dry-run` / `comment` / `propose`. No anula las reglas marcadas **No** arriba. |
| `--comment-prefix TEXT` | `""` | Texto después del marcador `[RH-VEX-AUTO]` (ej. un ID de ticket). |

### Alcance

| Flag | Por defecto | Efecto |
|---|---|---|
| `--app-name NAMES` | - | Nombres exactos separados por comas, sin distinguir mayúsculas. |
| `--app-guid GUID` | - | Un GUID de aplicación. |
| `--apps-file FILE` | - | Un nombre o GUID por línea. Las apps no encontradas se listan y la ejecución termina con `1`. |
| `--max-apps N` | - | Limita el número de aplicaciones. |
| `--include-sandbox` | off | También lee hallazgos de sandboxes (nunca se escriben). |
| `--include-closed` | off | Incluye hallazgos `CLOSED`. |
| `--violates-policy` | off | Solo hallazgos que incumplen la política. |
| `--severity-gte {0..5}` | - | Severidad mínima (`0` Info a `5` Very High). |
| `--cve CVES` | - | IDs de CVE separados por comas. |
| `--redhat-jars-only` | off | Omite los JARs que no son de Red Hat (de todos modos son `NOT_MATCHED` salvo que aplique una regla). |
| `--no-sbom` | off | No lee el SBOM para detectar productos. |
| `--require-quarkus-app` | off | Solo actúa en apps que contienen un JAR de Quarkus. |
| `--include-non-matched` | off | Añade al CSV las filas no mitigadas (`EVIDENCE_UNAVAILABLE` / `EVALUATION_ERROR` siempre se incluyen). |

`--app-name`, `--app-guid` y `--apps-file` son mutuamente excluyentes; los valores vacíos terminan con `2`. Usa `--apps-file` para nombres que contienen comas.

### Evidencia, salida y conexión

| Flag | Por defecto | Efecto |
|---|---|---|
| `--rules FILE` | - | Reglas curadas y `maven_group_overrides` ([rules.example.json](rules.example.json)). JSON, claves, regex o CPEs inválidos terminan con `2`. |
| `--cpe-prefix CPE` | auto | Fija streams de producto, ej. `cpe:/a:redhat:quarkus:3.20` (repetible). Un CPE solo con la versión mayor, como `quarkus:3`, solo bloquea o reporta conflictos. |
| `--no-legacy-vex` | off | Lee solo los documentos de `/vex-feed/`. |
| `--cache-dir DIR` | por usuario | Caché de VEX/OSV y `commented_ledger.json`. Por defecto `%LOCALAPPDATA%\veracode-rh-maven-sca` (Windows), `$XDG_CACHE_HOME` o `~/.cache/veracode-rh-maven-sca`. |
| `--cache-ttl SECONDS` | `86400` | TTL de la caché de OSV (`0` = no expira). Los documentos VEX se revalidan en cada ejecución; un 404 se recuerda 6 horas. |
| `--offline` | off | Solo caché y `--rules`; lo que no esté en caché queda `EVIDENCE_UNAVAILABLE`. |
| `--output FILE` | `veracode_redhat_sca_report.csv` | Reporte CSV. |
| `--plan-json FILE` | `<output>_plan.json` | Ruta del plan (con `--from-plan`: `<output>_<mode>_executed_plan.json`). |
| `--excel-bom` | off | BOM UTF-8 para Excel. |
| `--raw-cells` | off | No neutraliza fórmulas de hoja de cálculo. |
| `--profile NAME` | `default` | Sección en `~/.veracode/credentials`. |
| `--api-base URL` | auto | URL base de la API de Veracode. |
| `--rate-limit RPS` | `3.5` | Peticiones por segundo a Veracode, compartidas entre workers (finito, > 0). |
| `--max-workers N` | `6` | Aplicaciones procesadas en paralelo (≥ 1). |
| `--page-size N` | `500` | Tamaño de página de Veracode (1 a 500). |
| `--ca-cert FILE` | - | Bundle de CA para proxies con inspección TLS (ej. Zscaler). |

Las rutas de salida, plan, reconciliación y `--from-plan` deben ser todas distintas (si no, termina con `2`).

-----

## Salidas y códigos de salida

| Archivo | Contenido |
|---|---|
| `<output>.csv` | Una fila por hallazgo: versiones, clasificación, confianza, fuente de evidencia, resumen legible de la decisión, evidencia VEX/RHSA/OSV, estado de la anotación existente, acción planificada, motivo de omisión, estado de ejecución y comentario. |
| `<output>_plan.json` | Plan para `--from-plan`, con el `status` de la ejecución, la acción de mitigación y los filtros. |
| `<output>_reconciliation.csv` | Por app/contexto: hallazgos esperados vs. obtenidos, productos detectados y estado `OK`, `NO_SCAN`, `MISMATCH`, `DEGRADED` (evidencia no disponible), `FAILED` o `NOT_PROCESSED`. |
| `<cache_dir>/commented_ledger.json` | Hallazgos ya comentados por `--mode comment`. Se bloquea mientras se actualiza, así que varias ejecuciones pueden compartir el directorio de caché. Un ledger corrupto termina con `2` en modo comment. |

Los archivos de `--rules`, `--from-plan`, `--apps-file`, el ledger y las credenciales pueden estar en UTF-8 con BOM o en UTF-16. El JSON debe ser estándar: `NaN`, `Infinity` y anidamientos muy profundos terminan con `2`.

Las celdas CSV que empiezan con `=`, `+`, `-`, `@`, tabulador, CR o LF reciben un `'` inicial salvo con `--raw-cells`. Si un archivo de salida está bloqueado (por ejemplo, abierto en Excel), la herramienta lo indica y escribe una copia con marca de tiempo a su lado.

| Código | Significado |
|---|---|
| `0` | Todo se leyó, evaluó y escribió. |
| `1` | Algo requiere atención: error de autenticación, app o contexto fallido, lectura del SBOM fallida, filas `EVIDENCE_UNAVAILABLE` / `EVALUATION_ERROR`, escritura fallida o de resultado desconocido, una app solicitada que no existe, o filtros de app con `--from-plan` que no coinciden con ningún item del plan. Los archivos se escriben igual; revisa el CSV de reconciliación y `Execution Detail`. |
| `2` | Se comprueba antes de cualquier petición: argumentos inválidos (ej. un `--cve` sin la forma `CVE-YYYY-NNNN`, un `--app-guid` que no es un GUID, un `--api-base` que no es https salvo localhost), `--rules` / `--from-plan` / ledger ilegibles, un item del plan sin GUID de app, ID de componente o CVE válidos, un bundle de CA inexistente o que no es PEM, un `--cache-dir` inutilizable, o una ruta de salida que es un archivo de entrada o es demasiado larga. No se escribió nada en Veracode. |
| `130` | Interrumpido (Ctrl+C o SIGTERM). Se escriben salidas parciales. |

-----

## Limitaciones

- Solo los builds de Red Hat se evalúan con evidencia de Red Hat y OSV. Los JARs upstream empaquetados necesitan una regla en `--rules`.
- Se asume que un build posterior de Red Hat de la misma versión upstream conserva los backports anteriores (confianza MEDIUM). El VEX de Red Hat solo lista los builds que publicó.
- La detección de producto depende de los JARs de Red Hat o del SBOM. Un producto cuyos JARs Veracode no reporta se trata como "sin producto", lo que bloquea las decisiones a nivel de stream.
- Los comentarios sueltos se registran en un ledger local. Comparte `--cache-dir` entre máquinas o usa `propose`, que Veracode registra por sí mismo.
- Desde el 2026-12-15 Red Hat publica menos builds de middleware en `/vex-feed/`. Los builds corregidos exactos que solo estaban en el feed ya no se pueden confirmar, así que se mitigan menos hallazgos que antes (en el corpus de prueba, un 7 % menos con el feed del 2026-12-19, ninguno erróneo).
- `redhat_group_map.json` es una copia de los datos legacy de Red Hat. Los artefactos nuevos faltan hasta que se regenere; agrégalos a `maven_group_overrides`.

-----

## Solución de problemas

| Síntoma | Solución |
|---|---|
| `Veracode credentials not found` | Define `VERACODE_API_KEY_ID` / `VERACODE_API_KEY_SECRET` o `~/.veracode/credentials`. |
| `401` / `403` al iniciar o en `POST /srcclr/v3/applications/{guid}/sca_annotations` | Revisa los roles en [Antes de ejecutar](#antes-de-ejecutar). Ante un `401`, revisa también el reloj del equipo: las firmas HMAC caducan y el mensaje muestra el desfase medido. |
| Muchas filas `EVIDENCE_UNAVAILABLE` | Red Hat u OSV no responden: revisa el proxy / `--ca-cert` y vuelve a ejecutar (los errores no se guardan en caché). |
| No se detecta producto en una app Quarkus | Permite el acceso al SBOM o pasa `--cpe-prefix cpe:/a:redhat:quarkus:3.20`. |
| `PROPOSED_BY_OTHER` al aprobar | Otra persona propuso esa mitigación; apruébala en la UI de Veracode si estás de acuerdo. |
| `FAILED_UNKNOWN` | El POST puede haberse aplicado; revisa el hallazgo en Veracode antes de volver a ejecutar. |

-----

## Notas de seguridad

- `--mode dry-run` es el modo por defecto y nunca escribe en Veracode.
- Las credenciales nunca se escriben en reportes, planes ni archivos de caché.
- Las respuestas `401`/`403` nunca se reintentan; se respeta `Retry-After`.
- Los GUID de aplicación, los IDs de CVE y los de OSV se validan antes de usarlos en una URL. `HTTPS_PROXY` / `NO_PROXY` se respetan en todos los hosts; la verificación TLS nunca se desactiva.
- Las fórmulas de hoja de cálculo se neutralizan y los archivos se reemplazan de forma atómica.
