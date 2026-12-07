# Veracode Red Hat Maven SCA

> **Idioma:** [English](README.md) | Español

`script.py` enriquece y agiliza el triaje de hallazgos de **Veracode SCA Upload & Scan** en **distribuciones Maven empresariales de Red Hat** (Red Hat build of Quarkus, Apache Camel, JBoss EAP, Keycloak/RHBK, AMQ Streams/Broker, Data Grid y otros runtimes). En una pasada idempotente por aplicación cruza los hallazgos de SCA Upload & Scan contra **Red Hat CSAF VEX**, **Red Hat Security Data API (Hydra)**, **GitHub Advisories**, **OSV.dev** y reglas JSON opcionales, generando un reporte auditable de solo lectura (`dry-run`) con su plan estructurado, y permitiendo opcionalmente publicar comentarios con evidencia del proveedor o flujos de mitigación mediante la API REST oficial de SCA Annotations de Veracode.

> Herramienta comunitaria, no soportada oficialmente por Veracode.

-----

## Antes de ejecutar: consideraciones clave

Revisa estos puntos antes de tu primera ejecución de escritura (`--mode comment` / `propose` / `approve`) para evitar errores de permisos o alcance inesperado:

1. **Solo SCA Upload & Scan:** Esta herramienta trabaja sobre hallazgos de **SCA Upload & Scan** (`component_id` + `cve_name`) vía `/srcclr/v3/applications/{appGuid}/sca_annotations`. Los hallazgos de SCA Agent-Based se omiten automáticamente.
2. **Las anotaciones aplican a nivel de aplicación:** En Veracode SCA Upload & Scan las anotaciones se aplican a nivel de **Application Profile** por par `(component_id, cve_name)`. Con `--include-sandbox` también se inspeccionan sandboxes y las mutaciones se deduplican por `(app_guid, component_id, cve_name)`.
3. **Usa el flujo en dos fases (`--from-plan`) para despliegues revisados:** Ejecuta primero `--mode dry-run`, revisa el CSV y `*_plan.json` (agrega `"skip": true` o elimina cualquier entrada que quieras excluir) y luego ejecuta `--mode comment` / `propose` / `approve` con `--from-plan` para escribir **únicamente** lo revisado.
4. **Roles distintos para proponer vs. aprobar mitigaciones:** `--mode comment` y `--mode propose` requieren `Results API` (o usuario UI `Reviewer` / `Security Lead`). `--mode approve` y `--mode propose-and-approve` requieren `Mitigation API` (o usuario UI `Mitigation Approver`).
5. **Auto-detección vía SBOM vs. `--cpe-prefix`:** Por defecto la herramienta consulta la API de SBOM CycloneDX de Veracode (`GET /srcclr/sbom/v1/targets/{appGuid}/cyclonedx?type=application&vulnerability=false`) para detectar los CPEs de productos Red Hat incluso cuando los JARs del framework tienen 0 CVEs. Si la cuenta no tiene acceso al SBOM (HTTP 403/404), cae automáticamente a detección por hallazgos; usa `--cpe-prefix` (ej. `--cpe-prefix cpe:/a:redhat:quarkus:3`) si quieres fijar streams manualmente.
6. **Nunca mitiga componentes marcados como afectados:** Si Red Hat CSAF VEX o Security Data API marcan el artefacto o stream como `known_affected` / `Affected` / `Fix deferred` / `Will not fix` (sin versión `fixed` aplicable), el hallazgo queda marcado como `CONFLICT_AFFECTED_IN_VEX` y se omite.
7. **Idempotencia de comentarios standalone con ledger local:** `GET /sca_annotations` devuelve únicamente las listas `proposed`, `approved` y `rejected`. Para evitar duplicar comentarios en hallazgos sin mitigación, `--mode comment` registra cada `(app_guid, component_id, cve_name)` comentado en `<cache_dir>/commented_ledger.json`. Conserva `--cache-dir` entre ejecuciones (o usa `--force` para forzar).
8. **Límite de GitHub Advisories API:** Las llamadas sin autenticar a `api.github.com/advisories` (usadas solo cuando el `groupId` Maven de un JAR con versión discrepante no viene en el path ni en el VEX) tienen un límite de 60 req/h. Define `GITHUB_TOKEN` para subirlo a 5,000 req/h en la primera corrida grande; las respuestas se cachean por CVE.
9. **Haz piloto primero con `--max-apps` y `--max-mutations`:** Valida credenciales y formato de comentarios en un alcance pequeño (ej. `--max-apps 5` en `dry-run` y `--max-mutations 3` en `--mode comment`) antes de correr sobre todo el portafolio.

-----

## Requisitos

|Requisito|Necesario para|
|---|---|
|Python 3.9+|Siempre|
|`requests`, `veracode-api-signing`|Siempre|
|Credenciales Veracode (`Results API` o `Reviewer`/`Security Lead`)|`dry-run`, `comment`, `propose`|
|Rol Veracode `Mitigation API` o `Mitigation Approver`|`approve`, `propose-and-approve`|
|HTTPS saliente a `api.veracode.{com,eu,us}`|Siempre|
|HTTPS saliente a `security.access.redhat.com`, `access.redhat.com`, `api.osv.dev`, `api.github.com`|Validación en vivo (no necesario con `--offline` + caché local / `--rules`)|
|`GITHUB_TOKEN` *(opcional)*|Ampliar la cuota de GitHub Advisories API de 60 a 5,000 req/h|

```bash
pip install --no-deps -r requirements.txt
```

`--no-deps` evita instalar `httpie` desde `veracode-api-signing`, ya que esta herramienta no lo utiliza.

-----

## Inicio rápido

1. **Configura tus credenciales** (en `~/.veracode/credentials` o variables de entorno):

   ```bash
   export VERACODE_API_KEY_ID="tu_api_id"
   export VERACODE_API_KEY_SECRET="tu_api_secret"
   # Opcional: amplía la cuota de GitHub Advisories en la primera corrida
   export GITHUB_TOKEN="ghp_..."
   ```

2. **Dry run (solo lectura):** Evalúa los hallazgos y genera `rh_audit.csv`, `rh_audit_plan.json` y `rh_audit_reconciliation.csv` sin modificar nada en Veracode. Puedes acotar el alcance con `--apps-file` (un nombre o GUID por línea, admite comentarios `#`) o `--max-apps`:

   ```bash
   python script.py \
     --apps-file apps.txt \
     --include-non-matched \
     --output rh_audit.csv \
     --excel-bom
   ```

3. **Revisa `rh_audit.csv` y `rh_audit_plan.json`:** Verifica `Classification`, `Veracode Version` vs. `Real Artifact Version`, `VEX URL`, `RHSA URL`, `OSV Vuln ID` y `Comment Text`. Para excluir cualquier fila antes de escribir, bórrala de `rh_audit_plan.json` o agrega `"skip": true`.

4. **Piloto de comentarios sobre el plan revisado (`--max-mutations 3`):**

   ```bash
   python script.py \
     --mode comment \
     --from-plan rh_audit_plan.json \
     --max-mutations 3 \
     --output rh_comment_pilot.csv
   ```

5. **Proponer mitigaciones (`FP` por defecto) sobre el plan revisado:**

   ```bash
   python script.py \
     --mode propose \
     --mitigation-action FP \
     --from-plan rh_audit_plan.json \
     --output rh_propose_out.csv
   ```

6. **Aprobar mitigaciones propuestas** *(requiere `Mitigation Approver` / `Mitigation API`)*:

   ```bash
   python script.py \
     --mode approve \
     --from-plan rh_audit_plan.json \
     --output rh_approve_out.csv
   ```

> **¿Ejecución programada desatendida?** Todos los modos también funcionan en vivo sin `--from-plan` (incluido `--mode propose-and-approve` para ejecutar `FP` → `APPROVE` en dos pasos).

-----

## Cómo funciona (orden de ejecución)

```mermaid
flowchart LR
  A["APIs de Veracode<br/>Findings v2 + SBOM v1<br/>+ SCA Annotations"] --> B["Parsear JARs +<br/>Detectar CPEs Red Hat"]
  B --> C["Validar Evidencia<br/>Red Hat CSAF VEX / Hydra<br/>+ OSV.dev / GHSA"]
  C --> D["Salida Dry Run<br/>CSV + plan.json<br/>+ Reconciliacion CSV"]
  D --> E["Revisar plan.json<br/>excluir o ajustar filas"]
  E --> F["Ejecutar --from-plan<br/>comment / propose / approve<br/>via SCA Annotations API"]
  C -.-> G["Guardia: known_affected<br/>CONFLICT_AFFECTED_IN_VEX<br/>omitido para revision manual"]
```

1. **Validación al inicio:** Resuelve credenciales Veracode, detecta automáticamente la región (`api.veracode.com`, `api.veracode.eu` o `api.veracode.us`) desde el prefijo del API ID y valida conectividad con `GET /healthcheck/status`.
2. **Lectura de aplicación e inventario (por app):**
   - Consulta anotaciones SCA existentes vía `GET /srcclr/v3/applications/{appGuid}/sca_annotations?annotation_type=VULNERABILITY`. Si esta llamada falla en un modo de escritura (sin `--force`), se omiten mutaciones en esa app (`ANNOTATIONS_FETCH_FAILED`) para nunca escribir a ciegas.
   - Consulta el SBOM CycloneDX vía `GET /srcclr/sbom/v1/targets/{appGuid}/cyclonedx?type=application&vulnerability=false` (salvo `--no-sbom`) para detectar CPEs de productos Red Hat en todo el inventario.
   - Consulta hallazgos SCA Upload & Scan vía `GET /appsec/v2/applications/{appGuid}/findings?scan_type=SCA` (y sandboxes si se pasa `--include-sandbox`).
3. **Parsing de artefactos:** Extrae `groupId`, `artifactId`, versión real de compilación y versión upstream de JARs Red Hat (`*.redhat-*`, `*.rhelN-redhat-*`, `*.jbossorg-*`, `*.fuse-*`, `*.eap-*`) y JARs upstream empaquetados dentro de apps Red Hat (salvo `--redhat-jars-only`).
4. **Verificación de evidencia (con caché en disco *single-flight*):**
   - Reglas curadas `--rules` (`RULE_OVERRIDE`)
   - Red Hat CSAF VEX (`fixed` en la misma línea upstream + RHSA → `RH_BACKPORT_FIXED` / `RH_MISCATALOGED_VERSION_FIXED`; `known_not_affected` + justificación → `RH_VEX_NOT_AFFECTED`)
   - Respaldo con Red Hat Security Data API cuando no existe CSAF VEX (`RH_HYDRA_NOT_AFFECTED`)
   - Conciliación bidireccional de versión upstream vía GitHub Advisories + OSV.dev (`RH_MISCATALOGED_VERSION_FIXED`), enriqueciendo además los matches `fixed` del VEX con la confirmación de OSV cuando está disponible
5. **Fase de mutación (solo modos de escritura):** Deduplica por `(app_guid, component_id, cve_name)`, respeta `--max-mutations`, envía `POST /srcclr/v3/applications/{appGuid}/sca_annotations` y registra comentarios standalone en `commented_ledger.json`.
6. **Escritura atómica de reportes:** Genera el CSV principal, el plan JSON (sin sobrescribir nunca el archivo de `--from-plan`) y el CSV de reconciliación.

-----

## Credenciales y roles

Las credenciales se leen primero desde variables de entorno y luego desde `~/.veracode/credentials` (`[default]` o `--profile`):

```ini
# Linux/macOS: ~/.veracode/credentials   Windows: C:\Users\<usuario>\.veracode\credentials
[default]
veracode_api_key_id = YOUR_API_KEY_ID
veracode_api_key_secret = YOUR_API_KEY_SECRET
```

|Variable|Uso|
|---|---|
|`VERACODE_API_KEY_ID` / `VERACODE_API_KEY_SECRET`|Autenticación HMAC de Veracode (también acepta `VERACODE_API_ID` / `VERACODE_API_KEY`)|
|`VERACODE_API_BASE`|Sobreescritura opcional de la URL base REST de Veracode (auto-detectada por defecto)|
|`GITHUB_TOKEN`|Token opcional para ampliar el límite de GitHub Advisories API (5,000 req/h vs. 60 req/h)|

|Modo|APIs de Veracode invocadas|Rol mínimo (Cuenta API / Usuario UI)|
|---|---|---|
|`dry-run`|Findings v2, SBOM v1 *(opcional)*, `GET sca_annotations`|`Results API` / `Reviewer` o `Security Lead`|
|`comment`|`POST sca_annotations` (`action=COMMENT`)|`Results API` / `Reviewer` o `Security Lead`|
|`propose`|`POST sca_annotations` (`action=FP\|BYENV\|BYDESIGN\|ACCEPTRISK`)|`Results API` / `Reviewer` o `Security Lead`|
|`approve` / `propose-and-approve`|`POST sca_annotations` (`action=APPROVE`)|`Mitigation API` / `Mitigation Approver`|

-----

## Referencia de línea de comandos

### Modos y mutaciones

|Flag|Default|Descripción|
|---|---|---|
|`--mode MODE`|`dry-run`|`dry-run`, `comment`, `propose`, `approve` o `propose-and-approve`.|
|`--from-plan FILE`|-|Ejecuta `--mode` estrictamente sobre un `*_plan.json` revisado. Nunca sobrescribe el archivo de entrada.|
|`--mitigation-action ACTION`|`FP`|Motivo de mitigación para `propose` / `propose-and-approve`: `FP`, `BYENV`, `BYDESIGN`, `ACCEPTRISK`.|
|`--max-mutations N`|-|Límite máximo de escrituras en Veracode por ejecución.|
|`--force`|False|Ignora controles de idempotencia (`ALREADY_COMMENTED`, `ALREADY_PROPOSED`, `ALREADY_ACCEPTED`).|
|`--comment-prefix TEXT`|`""`|Prefijo opcional insertado en los comentarios de Veracode (después de `[RH-VEX-AUTO]`).|

### Alcance y filtros

|Flag|Default|Descripción|
|---|---|---|
|`--app-name NAMES`|-|Nombres exactos de apps separados por coma (insensible a mayúsculas; excluyente con `--app-guid` y `--apps-file`).|
|`--app-guid GUID`|-|GUID de una aplicación específica (excluyente con `--app-name` y `--apps-file`).|
|`--apps-file FILE`|-|Archivo con un GUID o nombre exacto de aplicación por línea (ignora líneas vacías y comentarios `#`; funciona en modo live y con `--from-plan`).|
|`--max-apps N`|-|Limita el número total de aplicaciones procesadas.|
|`--include-sandbox`|False|Incluye hallazgos SCA de sandboxes (mutaciones deduplicadas por app).|
|`--include-closed`|False|Incluye hallazgos `CLOSED` en la evaluación.|
|`--violates-policy`|False|Evalúa solo hallazgos que incumplen política (filtro cliente).|
|`--severity-gte {0..5}`|-|Severidad mínima (`0`=Info .. `5`=Very High).|
|`--cve CVES`|-|CVEs separados por coma para acotar la evaluación.|
|`--redhat-jars-only`|False|Evalúa solo JARs con sufijo Red Hat (omite JARs upstream empaquetados).|
|`--no-sbom`|False|Desactiva lectura de SBOM CycloneDX para auto-detección de productos Red Hat.|
|`--require-quarkus-app`|False|Solo planifica/aplica acciones en apps con al menos un artefacto Quarkus.|
|`--include-non-matched`|False|Incluye en el CSV los hallazgos evaluados sin match.|

### Evidencia, salida y conexión

|Flag|Default|Descripción|
|---|---|---|
|`--rules FILE`|-|Archivo JSON opcional de reglas/overrides (ver [rules.example.json](rules.example.json)).|
|`--cpe-prefix CPE`|-|Repetible. Fija prefijos CPE de Red Hat en CSAF VEX / Hydra en lugar de auto-detección por app.|
|`--cache-dir DIR`|`.cache/veracode_redhat_sca`|Directorio de caché para VEX, Hydra, GitHub Advisories, OSV y `commented_ledger.json`.|
|`--cache-ttl SECONDS`|`86400`|TTL de caché en segundos (`0` = sin expiración).|
|`--offline`|False|Desactiva consultas de red a Red Hat, GitHub y OSV (solo caché + `--rules`).|
|`--output FILE`|`veracode_redhat_sca_report.csv`|Ruta del CSV principal.|
|`--plan-json FILE`|`<output_stem>_plan.json`|Ruta personalizada del plan JSON.|
|`--excel-bom`|False|Escribe UTF-8 BOM en CSVs para Excel.|
|`--raw-cells`|False|Escribe celdas CSV literales (desactiva neutralización de fórmulas).|
|`--profile NAME`|`default`|Sección dentro de `~/.veracode/credentials`.|
|`--api-base URL`|Auto|Sobreescribe la URL base de Veracode REST API.|
|`--rate-limit RPS`|`3.5`|Máximo req/s hacia Veracode API (token bucket compartido entre hilos).|
|`--max-workers N`|`6`|Hilos concurrentes entre aplicaciones.|
|`--page-size N`|`500`|Tamaño de página de Veracode (`1`–`500`).|
|`--ca-cert FILE`|-|Bundle CA personalizado (`.pem`) para inspección SSL corporativa (ej. Zscaler).|

-----

## Clasificaciones y guardias de seguridad

|Clasificación|¿Match?|Significado|
|---|---|---|
|`RH_VEX_NOT_AFFECTED`|Sí|Red Hat CSAF VEX marca el artefacto exacto o el componente del producto detectado como `known_not_affected` (registra justificación como `vulnerable_code_not_present`).|
|`RH_BACKPORT_FIXED`|Sí|Red Hat CSAF VEX marca la compilación Red Hat como `fixed` en la misma línea upstream (`real_version >= fixed_version`), registrando la URL del RHSA.|
|`RH_HYDRA_NOT_AFFECTED`|Sí|Red Hat Security Data API (`package_state`) declara el componente como `Not affected` cuando no existe archivo CSAF VEX.|
|`RH_MISCATALOGED_VERSION_FIXED`|Sí|La versión upstream del JAR difiere de la versión emparejada; confirmado corregido por Red Hat CSAF VEX (RHSA) y/o OSV.dev (versión emparejada afectada, versión upstream real no afectada).|
|`RULE_OVERRIDE`|Sí|Coincidió con una regla habilitada en `--rules`.|
|`CONFLICT_AFFECTED_IN_VEX`|No|Red Hat CSAF VEX o Security Data API marca el componente/stream como afectado (`known_affected` / `Affected` / `Fix deferred` / `Will not fix`). Nunca se auto-mitiga.|
|`NOT_MATCHED`|No|No se encontró evidencia oficial en VEX, Hydra, OSV ni reglas.|

**Guardias integradas:**
- **Sin extrapolación entre ramas en `fixed`:** Un `fixed` en `3.8.4.redhat-00002` nunca mitiga `3.9.1.redhat-00001`.
- **Match exacto obligatorio en JARs upstream empaquetados:** Los JARs sin sufijo Red Hat nunca hacen match con entradas VEX sin versión.
- **Sin escrituras a ciegas:** Si falla `GET sca_annotations`, se bloquean las mutaciones de esa app (`ANNOTATIONS_FETCH_FAILED`).

-----

## Archivos de salida y códigos de salida

Las celdas CSV que comienzan con `=`, `+`, `-`, `@`, tab, CR o LF se prefijan con `'` salvo que se pase `--raw-cells`. Todos los archivos se escriben de forma atómica.

|Archivo|Contenido|
|---|---|
|`<output>.csv`|Evaluación por hallazgo, comparación de versiones, URLs de evidencia VEX/RHSA/OSV, acción planeada, estado de ejecución y texto del comentario.|
|`<output>_plan.json`|Plan JSON estructurado compatible con `--from-plan` (nunca sobrescribe el plan de entrada al usar `--from-plan`).|
|`<output>_reconciliation.csv`|Conteos esperados vs. recuperados, productos Red Hat detectados y estado (`OK`, `NO_SCAN`, `MISMATCH`, `FAILED`) por app/contexto.|
|`<cache_dir>/commented_ledger.json`|Registro local de idempotencia de tuplas `(app_guid, component_id, cve_name)` ya comentadas en `--mode comment`.|

|Código|Significado|
|---|---|
|`0`|Completo: todas las consultas y mutaciones finalizaron correctamente.|
|`1`|Incompleto: error de autenticación/permisos, fallo al consultar un contexto o mutación fallida (revisar `*_reconciliation.csv` y `Execution Detail`).|
|`2`|Argumentos inválidos, `--rules` / `--from-plan` ilegible o ruta de salida inválida.|
|`130`|Interrumpido (`Ctrl+C`); las apps en cola se cancelan limpiamente.|

-----

## Solución de problemas

|Síntoma|Solución|
|---|---|
|`Veracode credentials not found`|Exporta `VERACODE_API_KEY_ID` / `VERACODE_API_KEY_SECRET` o configura `~/.veracode/credentials`.|
|`HTTP 401` / `HTTP 403` en `POST .../sca_annotations`|Verifica los roles de la cuenta: `Results API` para `comment`/`propose`; `Mitigation API` (o usuario UI `Mitigation Approver`) para `approve`.|
|0 matches en una app Quarkus cuyos únicos CVEs están en Netty|Verifica acceso al API de SBOM (no pases `--no-sbom`), o fija el stream manualmente con `--cpe-prefix cpe:/a:redhat:quarkus:3`.|
|Falta `groupId` / consultas lentas en librerías desconocidas|Exporta `GITHUB_TOKEN` para subir la cuota de GitHub Advisories a 5,000 req/h, o agrega `maven_group_overrides` en `--rules`.|
|Error SSL detrás de proxy corporativo / Zscaler|Pasa `--ca-cert /ruta/al/bundle-corporativo.pem`.|
|`--mode comment` vuelve a comentar desde otra máquina|Comparte o persiste `--cache-dir` (`commented_ledger.json`), o avanza a `--mode propose` donde Veracode guarda el estado nativamente.|

-----

## Notas de seguridad

- El modo por defecto es solo lectura (`--dry-run`); nunca modifica Veracode salvo que se indique explícitamente un `--mode` de escritura.
- Las credenciales se leen de `~/.veracode/credentials` o variables de entorno y nunca se escriben en reportes, planes ni caché.
- Todas las llamadas HTTP usan sesiones por hilo, rate limiting compartido, manejo de `Retry-After` y fallo inmediato en errores de autenticación (`401`/`403` nunca se reintentan).
- Los CSV neutralizan fórmulas por defecto y se escriben mediante reemplazo atómico con archivo temporal.

-----

## Ejecución de pruebas

```bash
python -m unittest discover -s tests -v
```
