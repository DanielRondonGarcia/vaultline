# Control Plane y Worker Agent

## Objetivo

Diseñar Vaultline como una plataforma centralizada de respaldo y restauración para volúmenes Docker, PVCs de Kubernetes y rutas nativas explícitas, compuesta por:

- Un `Control Plane` con UI, API, scheduler, metadatos, secretos y auditoría.
- Uno o varios `Worker Agent` desplegados en hosts con Docker, Kubernetes o filesystem nativo.
- Un runtime de ejecución reutilizable basado en la imagen actual de backup/restore del proyecto.

El sistema debe permitir operar backups y restores de forma centralizada usando principalmente `restic` + `rclone`, con soporte de backups en frío o en caliente donde aplique, gestión de retención y operación remota segura.

## Alcance funcional

La primera línea de producto debe cubrir:

- Registro seguro de workers desde el Control Plane.
- Inventario remoto de hosts, contenedores, compose projects, volúmenes y mounts.
- Definición de `Backup Targets` centralizados.
- Gestión de secretos por target, por backend y por worker.
- Gestión de `rclone.conf` y perfiles lógicos por target.
- Políticas de retención parametrizables desde UI/API.
- Ejecución remota de:
  - backup on-demand,
  - backup programado,
  - `restic snapshots`,
  - `restic stats`,
  - `restic forget --prune`,
  - restore dry-run,
  - restore real,
  - stop/start/restart de contenedores implicados.
- Auditoría completa de acciones sensibles.
- UI con autenticación configurable: `basic`, `OIDC` o `SAML`.

## No objetivos iniciales

Para evitar un alcance riesgoso en la primera iteración, quedan fuera del MVP:

- Shell remoto arbitrario.
- Ejecución libre de comandos Docker desde UI.
- Acceso remoto directo del Control Plane a `docker.sock`.
- Multi-control-plane activo/activo.
- Gestión genérica de secretos empresariales externos como requisito obligatorio del MVP.
- Auto-remediación completa posterior a restore sin validación humana.

## Principios de diseño

1. El Control Plane no ejecuta operaciones Docker directamente en hosts remotos.
2. El `docker.sock` solo se monta en el `Worker Agent` local del host.
3. Las operaciones de backup/restore se ejecutan en jobs efímeros o controlados por el worker.
4. El runtime existente del repositorio se reutiliza como motor de ejecución.
5. Toda comunicación entre CP y Worker usa autenticación mutua obligatoria.
6. Ningún secreto de enrolamiento o material criptográfico sensible debe ocultarse en código fuente.
7. Toda acción destructiva requiere trazabilidad, expiración y validación explícita.
8. El modelo operativo debe soportar modo frío y modo caliente por target.

## Arquitectura lógica

### Componentes principales

#### 1. Control Plane

Servicio central con las siguientes responsabilidades:

- API de administración y operación.
- UI web.
- Scheduler central.
- Inventario y metadata.
- Gestión de secretos.
- Gestión de políticas.
- Emisión y rotación de certificados para workers.
- Auditoría.
- Coordinación de operaciones remotas.

#### 2. Worker Agent

Servicio residente por host Docker, con las siguientes responsabilidades:

- Mantener una conexión segura con el Control Plane.
- Reportar inventario y health.
- Resolver operaciones locales contra Docker.
- Lanzar jobs de backup/restore.
- Aplicar políticas operativas locales.
- Manejar secretos efímeros en memoria o archivos temporales.
- Aislar el acceso al `docker.sock`.

#### 3. Runtime de ejecución

Se reutiliza el runtime actual del repositorio:

- Imagen actual de `docker-volume-backup`.
- Modo backup.
- Modo restore.
- Estrategia única `restic` (la estrategia TAR fue eliminada).
- Restore inteligente ya implementado.

El worker no debe reimplementar la lógica compleja de backup/restore si ya existe en el runtime actual.

#### 4. Base de datos de metadatos

Persistencia del Control Plane para:

- workers,
- hosts,
- backup targets,
- storage profiles,
- retention policies,
- jobs,
- snapshots indexados,
- auditoría,
- sesiones de enrolamiento,
- configuración de auth,
- secretos referenciados.

#### 5. Vault interno

Componente lógico o servicio interno del Control Plane para guardar:

- secretos cifrados por target,
- certificados emitidos,
- `RESTIC_PASSWORD`,
- credenciales cloud,
- configuración de `rclone`,
- bootstrap secrets,
- claves de firma interna.

#### 6. Identity Provider

Proveedor de identidad configurable:

- `basic` para despliegues simples o contingencia.
- `OIDC` preferido para integración con Entra ID.
- `SAML` cuando sea requerido por el entorno.

## Topología de despliegue

### En el Control Plane

- `cp-api`
- `cp-ui`
- `cp-scheduler`
- `cp-db`
- `cp-vault`

En despliegues pequeños, `cp-api`, `cp-ui` y `cp-scheduler` pueden convivir en un solo servicio lógico.

### En cada host administrado

- `worker-agent`
- acceso local a `docker.sock`
- jobs efímeros de backup/restore usando la imagen del proyecto

## Modelo de confianza (release mayor sin migración)

### Regla principal

El canal puede usar HTTP en redes privadas de confianza; HTTP no es confidencial.

### Reglas

- El worker debe autenticarse ante el CP con HMAC-SHA256 y secreto por worker.
- Cada solicitud lleva worker-ID, versión, timestamp, nonce y firma del método,
  ruta, query y hash del body; el CP no usa certificados de cliente.
- Cada orden crítica debe llevar:
  - identificador único,
  - timestamp,
  - expiración,
  - firma lógica del mensaje,
  - actor origen,
  - target destino.
- El worker debe rechazar órdenes expiradas o reusadas.

## Enrolamiento seguro de workers

### Decisión

No usar un `salt` oculto en código. Eso no es un control robusto.

### Diseño propuesto

Al bootstrap del Control Plane:

- se genera una CA interna,
- se genera un `bootstrap secret` aleatorio,
- se almacena en el vault interno,
- se habilita la emisión de tokens de enrolamiento de un solo uso.

### Flujo de enrolamiento

1. Un administrador crea un enrolamiento para un host o worker.
2. El CP genera:
   - `worker_enrollment_token`,
   - `worker_id`,
   - TTL corto,
   - URL y CA del servidor solo si se usa HTTPS,
   - parámetros mínimos de conexión.
3. El operador arranca el worker con ese token.
4. El worker usa HTTP local o HTTPS server-only hacia el CP.
5. El worker presenta su token de enrolamiento.
6. El CP valida el token y responde con un desafío.
7. El worker conserva el secreto en un archivo local protegido.
8. El worker completa el enrolamiento HMAC una sola vez.
9. El CP activa la credencial y sus metadatos de versión.

### Implementación inicial aterrizada

La primera iteración implementa este flujo de forma pragmática:

- el HTTPS opcional genera y persiste certificados del servidor,
- el admin crea un enrolamiento HMAC de un solo uso con `worker_id` preasignado,
- el token se persiste en hash, no en claro,
- el secreto HMAC se entrega al worker por un gestor de secretos fuera de banda,
- el CP conserva solo el digest y el worker persiste la credencial con permisos mínimos,
- mTLS, certificados de cliente, CSR, fingerprints y registro abierto no están soportados.

Los adaptadores históricos de `worker_enrollments` pueden existir en una base descartada,
pero no están conectados al servicio HMAC, no se leen ni se migran.

El token HMAC es de un solo uso; no existe fallback de certificado ni bearer.

### Material derivado

Si se requiere un hash de entorno para bootstrap, debe derivarse de:

- `worker_id`,
- `bootstrap secret`,
- token de un solo uso,
- `salt` aleatorio por worker,
- KDF robusta.

El `salt` debe persistirse como dato de configuración del worker o del enrolamiento, no como secreto hardcodeado.

## Modelo funcional

### Entidades principales

#### Worker

- `id`
- `name`
- `status`
- `version`
- `host_name`
- `docker_endpoint_mode`
- `last_seen_at`
- `credential_version`
- `labels`

#### Host Inventory

- `worker_id`
- `docker_info`
- `compose_projects`
- `containers`
- `volumes`
- `mounts`
- `networks`

#### Backup Target

Representa un activo administrable.

Campos sugeridos:

- `id`
- `name`
- `worker_id`
- `runtime_type` = `docker|kubernetes|native`
- `compose_project` (Docker/Compose only)
- `volume_targets[]` (Docker/Compose bind paths)
- `namespace` and `pvc_names[]` (Kubernetes only)
- `filesystem_paths[]` (native filesystem workers only; one or more explicit Linux or Windows paths)
- `backup_mode` = `hot|cold` (`native` targets are hot-only)
- `backup_strategy` = `restic` (única estrategia admitida; el modo TAR fue eliminado)
- `storage_profile_id`
- `retention_policy_id`
- `execution_policy_id`
- `restore_defaults`
- `labels`
- `enabled`

#### Storage Profile

Define el backend y credenciales lógicas.

- `id`
- `type` = `local|s3|scp|rclone|restic-repo`
- `restic_repository`
- `rclone_profile_name`
- `rclone_config_secret_ref`
- `credential_secret_refs[]`
- `extra_env`
- `verification_policy`

#### Secret Material

- `id`
- `scope` = `global|worker|target|storage-profile`
- `type`
- `ciphertext`
- `key_version`
- `metadata`

#### Retention Policy

- `id`
- `name`
- `keep_last`
- `keep_hourly`
- `keep_daily`
- `keep_weekly`
- `keep_monthly`
- `keep_yearly`
- `prune_after_backup`
- `check_after_prune`

#### Execution Policy

- `id`
- `name`
- `stop_containers`
- `restart_after_backup`
- `allow_hot_backup`
- `pre_commands[]`
- `post_commands[]`
- `timeout_seconds`
- `retry_policy`
- `concurrency_limit`

#### Backup Job

- `id`
- `target_id`
- `worker_id`
- `type` = `backup|restore|snapshot-list|stats|prune|stop|start|restart`
- `requested_by`
- `trigger` = `manual|schedule|policy|system`
- `status`
- `submitted_at`
- `started_at`
- `finished_at`
- `result_summary`
- `log_ref`
- `audit_ref`

#### Snapshot Catalog

Catálogo local de metadatos conocidos para acelerar UI.

- `id`
- `target_id`
- `snapshot_id`
- `created_at`
- `hostname`
- `paths`
- `size_bytes`
- `tags`
- `origin_worker_id`
- `last_verified_at`

## API del Control Plane

### Principios

- API versionada: `/api/v1`
- respuestas idempotentes cuando aplique
- todas las acciones sensibles generan evento de auditoría
- operaciones largas devuelven `job_id`

### Endpoints sugeridos

#### Auth

- `POST /api/v1/auth/login`
- `GET /api/v1/auth/me`
- `POST /api/v1/auth/logout`
- `GET /api/v1/auth/providers`

#### Workers

- `POST /api/v1/admin/worker-enrollments`
- `GET /api/v1/workers`
- `GET /api/v1/workers/{workerId}`
- `POST /api/v1/admin/workers/{workerId}/rotate`
- `POST /api/v1/workers/{workerId}/disable`

#### Inventory

- `GET /api/v1/workers/{workerId}/inventory`
- `POST /api/v1/workers/{workerId}/inventory/refresh`

#### Backup Targets

- `GET /api/v1/targets`
- `POST /api/v1/targets`
- `GET /api/v1/targets/{targetId}`
- `PUT /api/v1/targets/{targetId}`
- `POST /api/v1/targets/{targetId}/enable`
- `POST /api/v1/targets/{targetId}/disable`

Target source contract:

| Runtime | Source fields | Notes |
|---|---|---|
| `docker` | `compose_project`, `volume_targets[]`, `runtime_volumes` | Existing Docker/Compose behavior remains unchanged; dispatch may map sources under `/backup` for container execution. |
| `kubernetes` | `namespace`, `pvc_names[]` | PVC names are explicit and validated against worker inventory; Docker volume fields stay empty. |
| `native` | `filesystem_paths[]` | Paths are explicit operator-entered source paths for the assigned native worker. The Control Plane persists and returns them as a list and includes the same list in dispatch payloads without rewriting Windows paths or paths with spaces into `/backup` paths. Native targets are hot-only because this runtime cannot stop Docker containers and the MVP has no application-quiesce mechanism. |

Native filesystem targets use `runtime_type: "native"`, require at least one `filesystem_paths` entry, require `backup_mode: "hot"`, and must not specify Docker/Compose volume selectors or Kubernetes PVC selectors. SQLite stores `filesystem_paths_json` additively so legacy targets default to an empty list.

#### Backup targets manuales (aislados)

Los targets de backup manuales viven fuera de la tabla `targets`: el listado genérico alimenta scheduler, restore, lectura de snapshots, dashboard y propiedad del worker, así que por construcción ninguna de esas rutas puede exponerlos. Se gestionan metadatos del target y la transferencia binaria autenticada del stage volátil; la escritura del snapshot por el worker y la publicación de versiones pertenecen al worker y a la coordinación terminal ya implementada (T10), y el historial de versiones y la descarga confirmada están definidos en la sección "Version history, authorized downloads and retention (T5)" de estas mismas rutas manuales.

##### Almacenamiento de un destino manual

Un perfil rclone de **Storage** es un adaptador y puede usarse a la vez en targets normales y manuales; compartirlo está permitido. Lo exclusivo es el *repositorio*: cada destino manual mantiene una ruta que ningún otro target usa.

Para un perfil rclone estándar, Vaultline utiliza su propio `rclone.conf` y la ruta base de Restic en **Settings**. Si el perfil no declara `RESTIC_REPOSITORY`, el repositorio queda bajo `<ruta-base>/manual-targets/<id-del-destino>` en el remoto de ese perfil; cambiar el nombre del destino no cambia su ruta. El secreto de contraseña de Restic del perfil tiene prioridad y, solo en este modo, puede usarse la referencia predeterminada de Settings. No se sustituye el remoto del perfil por el rclone global. En el primer respaldo, el worker puede inicializar este repositorio si aún no existe. Si Restic informa que ya existe, el worker verifica el acceso con la contraseña configurada y no lo reemplaza.

Si el perfil declara `RESTIC_REPOSITORY`, se valida y usa ese valor. El perfil debe incluir su propia referencia de contraseña y el repositorio debe estar inicializado. El prefijo `rclone:` se normaliza, pero la ruta y el remoto conservan su escritura. Los destinos de equipos aislados necesitan acceso separado también en el proveedor de almacenamiento; la ruta por sí sola no sustituye permisos separados.

##### Transferencia binaria autenticada del stage volátil

El contenido de una exportación solo existe como stage volátil en la memoria del único proceso del Control Plane que recibió la subida: nunca se comparte entre procesos, réplicas ni instancias, y un reinicio del proceso o la expiración del TTL destruye los bytes en vuelo sin publicar ninguna versión; un worker que lee tras un reinicio o tras la expiración falla cerrado con el mismo `404`. El stage nunca entra en la base de datos, en job payloads, en logs ni en notificaciones, y la expiración de datos inactivos corre en un hilo periódico del ciclo de vida del servidor, independiente de cualquier petición.

- `POST /api/v1/manual-backup-targets/{target_id}/submissions`: subida binaria autenticada. Requiere una sesión activa de rol `operator` o superior (`401` sin sesión, `403` con rol insuficiente); la autorización exacta de envío del servicio de targets manuales se aplica ANTES de leer cualquier byte del cuerpo, y un operador no miembro y un target inexistente responden el mismo `404 {"error": "manual backup target not found"}`. Un target deshabilitado o con configuración de almacenamiento no validable se rechaza con `400` sin leer el cuerpo. El cuerpo es `application/octet-stream` (`415` en otro caso), exige un único `Content-Length` decimal válido entre `0` y el techo compartido de exportación inclusive: un `Transfer-Encoding`, longitudes duplicadas, longitudes no decimales o negativas responden `400`, una longitud anunciada mayor responde `413`, un cuerpo incompleto responde `413`. Solo esos rechazos con encuadramiento no confiable y los fallos durante la lectura acotada (cuerpo incompleto, deadline agotado) fuerzan el cierre de la conexión, porque el stream no puede resincronizarse; todo el resto de rechazos (autenticación, rol, target, tipo de contenido, metadatos, longitud mayor anunciada) y las respuestas de éxito conservan exactamente la semántica de conexión por defecto del servidor, igual que cualquier otra ruta, y las respuestas tempranas nunca cierran la conexión solo por haberse rechazado el envío. Los metadatos viajan solo en la cabecera `X-Manual-Backup-Metadata` (nunca en la URL) como base64url canónico de un objeto JSON UTF-8 acotado a 4 KiB con exactamente `filename` y opcionalmente `change_ticket`/`note`: cabeceras duplicadas, valores no canónicos, claves duplicadas o desconocidas responden el rechazo genérico `400`; los valores se validan en el handoff. La nueva envío exige una nota no vacía: un `note` ausente, `null` o solo espacios responde el rechazo fijo `400 {"error": "note is required"}` (a través del envelope de validación existente) antes de cualquier efecto secundario — sin staging, sin registro de metadatos y sin job encolado — conservando intactas las validaciones previas (nota no-texto, caracteres de control no permitidos y el límite de 1024 bytes UTF-8 con sus mensajes ya fijados) y sin alterar el orden de autorización del target, que sigue siendo el primer paso previo a la validación. Las versiones históricas confirmadas sin nota siguen siendo legibles y nunca se reescriben; el dominio y la base de datos no vuelven `note` no-nulo. A lo sumo 4 subidas pueden estar en vuelo por proceso de aplicación (desde que las cabeceras se validan y se acepta el cuerpo hasta el handoff); una quinta recibe un `503` no bloqueante, y las peticiones rechazadas antes de la lectura del cuerpo (sin sesión, sin autorización o con cabeceras inválidas) nunca ocupan un hueco. La lectura del cuerpo está acotada por un deadline total monotónico (con timeout de socket por fragmento y timeout original restaurado) y un tiempo agotado responde `408`. En éxito el coordinador revalida el target y el almacenamiento en el handoff y responde `202 {"job_id": ...}`; todos los errores son privados y llevan `Cache-Control: no-store`, y ni los bytes ni los metadatos se registran jamás en logs.
- `POST /api/v1/workers/{worker_id}/manual-backup-submissions/{job_id}/export`: lectura firmada del stage por el worker asignado. El cuerpo crudo, acotado a 4 KiB, debe ser un objeto JSON cuyo único campo es `lease_token`; sus bytes exactos se verifican con la identidad HMAC del worker existente ANTES de analizar el JSON o buscar el job, y después la puerta con lease en vivo decide: comando, estado, worker propietario, token en tiempo constante, deadline estrictamente futuro, submission pendiente, target habilitado vinculado al mismo worker y fingerprint de repositorio revalidado e igual al registrado; cualquier dependencia cambiada durante la revalidación re-ejecuta las comprobaciones tempranas. Una firma inválida o un transporte no autenticado responde la misma `401 {"error": ..., "code": "worker_auth_failed"}` que todas las rutas firmadas del worker: el `404` uniforme cubre solo job, lease, worker asignado, target y repositorio una vez verificada la identidad. El éxito responde `200` `application/octet-stream` con los bytes exactos del stage, `Cache-Control: no-store` y la cabecera acotada `X-Manual-Backup-Environment` con el entorno de ejecución transitorio del worker para este lease exacto (véase el párrafo siguiente). un job ausente, un lease incorrecto o vencido, un worker distinto o un target/repositorio cambiado responden uniformemente `404` sin consumir los bytes. Nada se expone en URLs, query strings, cabeceras o logs, y esta superficie no incluye ninguna ruta de credenciales. Los cuerpos de error de estas rutas son estables y genéricos (solo la clave `error`, salvo la `401` compartida de transporte). El worker puede reintentar bajo el mismo lease vivo; en caso contrario falla cerrado.

##### Entorno transitorio del worker en la exportación (por lease)

Las credenciales de repositorio de un target manual nunca persisten: el job durable `manual_backup.write` conserva su payload vacío de siempre. El Control Plane resuelve el entorno del worker solo en el momento de la lectura firmada, revalidando a través del servicio de targets manuales (T7) la configuración de almacenamiento actual del target en el instante del fetch, por lo que una configuración cambiada falla cerrado. El entorno resuelto viaja únicamente en la cabecera `X-Manual-Backup-Environment` de la respuesta `200` de export: base64url canónico de un objeto JSON UTF-8 acotado a 8 KiB con exactamente `RESTIC_REPOSITORY` (repositorio explícito del perfil o derivado del remoto del perfil y de Settings, según las reglas anteriores), `RESTIC_PASSWORD` (descifrado just-in-time para este lease; nunca registran en logs, en la base de datos, en job payloads ni en resultados) y `RCLONE_CONF_CONTENT` cuando se proporciona la configuración de rclone. Solo la exportación de escritura de un repositorio derivado puede añadir `MANUAL_BACKUP_INIT_REPOSITORY: "1"`. El worker valida la ruta gestionada y retira el indicador antes de invocar a Restic; no se acepta ninguna otra clave. Si la resolución falla cerrado (target ausente o deshabilitado, submission no pendiente, almacenamiento no validable o cambiado) o el valor codificado supera los 8 KiB, la ruta responde el `503 {"error": "manual backup environment is unavailable"}` estático y privado con `Cache-Control: no-store`, sin eco diagnóstico, sin consumir los bytes del stage y sin guardar nada en ningún estado durable; el valor jamás se escribe en logs. El worker valida la cabecera de forma estricta y simétrica (límite de 8 KiB, base64url canónico, claves permitidas, valores `str` no vacíos, repositorio canónico `rclone:`): una cabecera ausente, no válida o excesiva se trata como datos de stage ausentes — resultado fallido genérico de `manual_backup.write` en un único intento, sin reintentos y, por construcción, sin publicación de ninguna versión.

Estas rutas no exponen UI, no publican versiones y no ejecutan el worker: la ejecución real y la publicación terminal permanecen cerradas para su propia unidad de trabajo. La intercepción es exacta: solo la forma literal `/api/v1/manual-backup-targets/{id}/submissions` (cinco segmentos) y la forma literal `/api/v1/workers/{worker_id}/manual-backup-submissions/{job_id}/export` (siete segmentos) alcanzan estos manejadores; cualquier otra ruta, incluidos prefijos parecidos (`/api/v1/manual-backup-targets-other`), sufijos numéricos (`/api/v1/manual-backup-targets123/submissions`), profundidades distintas (`.../submissions/extra`) y todas las rutas de `targets` del API heredado, sigue el enrutado genérico sin cambios y nunca puede llegar a los manejadores manuales. Las aplicaciones construidas sin el runtime de transferencia mantienen un único `404` acotado en ambas rutas sin alterar el comportamiento del resto del API. Cada respuesta de estas rutas finaliza la conexión exactamente como el resto del servidor: un único viaje HTTP/1.0 válido por conexión, cerrada tras la respuesta (los cierres forzados descritos arriba ocurren antes de la respuesta exitosa); ninguna ruta de este API atiende una segunda petición en la misma conexión. Las respuestas sin autenticación de las rutas GET/HEAD de targets manuales llevan exactamente los mismos bytes que las respuestas sin autenticación del enrutado compartido (`401` con `{"error": "authentication required"}` completo, `Content-Length: 36`, sin `Connection` en la cabecera, conexión cerrada tras la respuesta); el detalle manual es de autenticación anticipada tal y como quedó definido en su unidad, mientras que `GET /api/v1/targets/{id}` nunca fue una ruta y sigue cayendo al `404 {"error": "not found"}` genérico sin autenticación. La misma igualdad byte a byte se comprobó diferencialmente contra el árbol previo en ambos modos de repositorio.

- `GET|HEAD /api/v1/manual-backup-targets`: listado acotado. Todo el rol `viewer` o superior autenticado puede listarlo, pero un operador o lector solo recibe los destinos autorizados para su rol exacto o, en un destino heredado, para su nombre de usuario y únicamente los campos `id`, `name` y `enabled`. Un administrador recibe todos los targets con `worker_id`, `storage_profile_id`, `retention_policy_id` y `allowed_usernames` añadidos; `allowed_roles` solo aparece en destinos gestionados por rol.
- `GET|HEAD /api/v1/manual-backup-targets/{id}`: detalle con la misma forma; un target ajeno o inexistente responde el mismo `404 {"error": "manual backup target not found"}` sin distinguir entre ambos. Los targets deshabilitados siguen siendo legibles para sus miembros y administradores.
- `POST /api/v1/manual-backup-targets`: solo administradores. La autenticación y el rol se comprueban antes de leer el cuerpo; después exige `Content-Type: application/json` (`415` en otro caso), lee el cuerpo contra el límite de 2 MiB de metadatos (un cuerpo que exceda el límite o una longitud anunciada incompleta responden `413`), lo decodifica y lo analiza JSON una sola vez: un cuerpo malformado responde `400` con un mensaje de error fijo (el contenido inválido nunca se devuelve), lo mismo que un cuerpo que no es un objeto. Acepta `name`, `worker_id`, `storage_profile_id` obligatorios y `retention_policy_id`, `enabled`, `allowed_usernames` y `allowed_roles` opcionales; cualquier campo desconocido (incluidos campos de identidad del actor) responde `400` y las peticiones rechazadas no mutan nada. Un `allowed_usernames` con un tipo no válido no se convierte en lista vacía: lo rechaza la validación. Sin `allowed_roles`, el destino se crea en modo heredado. Con `allowed_roles`, la lista solo puede contener `operator` y `viewer` (nombres exactos); `[]` no da acceso a ningún usuario no administrador. `null`, otros tipos, roles no válidos y el envío de ambos campos de autorización devuelven `400` sin cambio. El administrador conserva acceso implícito. Responde `201` con la serialización de administrador.
- `PATCH /api/v1/manual-backup-targets/{id}`: solo administradores y solo metadatos, con el mismo manejo de cuerpo (autenticación antes de leerlo, `application/json`, un único análisis, rechazos sin mutación y sin eco del contenido malformado). La autenticación de administrador se aplica una vez en la ruta; `storage_profile_id` es inmutable tras la creación (el API lo rechaza como campo no soportado); el resto de campos permitidos se reemplazan solo cuando se envían. Omitir `allowed_roles` conserva el modo actual. `allowed_usernames` por sí solo sigue reemplazando la lista de un destino heredado, pero se rechaza en uno ya gestionado por rol. Solo una conversión explícita con `allowed_roles` borra la lista heredada, sin inferir ni combinar concesiones. Los lectores autorizados pueden consultar historial, detalle, descargas y el estado de sus propios intentos, pero no enviar copias ni administrar destinos o retención; el envío sigue reservado a operadores autorizados y administradores en destinos habilitados.

- `DELETE /api/v1/manual-backup-targets/{id}`: solo administradores y solo metadatos (S1/S2). La autenticación precede a cualquier comprobación o cambio. Un destino sin historial que lo pinne se elimina respondiendo `204` sin cuerpo con `Cache-Control: no-store`; el destino se elimina del registro de destinos manuales y NADA más: nunca se emite ninguna llamada Restic, nunca se borran datos remotos ni se tocan perfiles de almacenamiento, credenciales, workers ni targets heredados. Un destino ausente responde el `404` uniforme `{"error": "manual backup target not found"}`. Un destino con al menos una versión confirmada responde `409` con `code` `manual_backup_target_has_versions` (los dumps se bloquean por esa misma versión confirmada, independientemente de su propio estado). Un destino con intentos aún conciliables — envío `manual_backup.write` en cola, en ejecución, `unconfirmed` o exitoso-sin-confirmar (también cuando el job asociado falta o su comando no coincide), o con trabajo de retención en vuelo — responde `409` con `code` `manual_backup_target_has_active_jobs`; la retención en curso bloquea incluso con cero versiones confirmadas. Los intentos terminales fallidos o cancelados nunca bloquean y su metadata de auditoría/versiones permanece inerte (no se borran intentos ni datos remotos); bloquear el caso exitoso-sin-confirmar garantiza que ninguna confirmación pueda quedar huérfana tras un borrado. La puerta lee solo metadatos acotados y acotados por destino: el registro de versiones proyecta solo los ids de job pendientes del destino y el repositorio de jobs responde una consulta acotada por comando y referencia de payload (`manual_target_id`) para retención, sin cargar payloads de todos los jobs. La puerta es consistente: lee primero el conjunto pendiente y después el conjunto confirmado bajo el mismo candado del ciclo de vida, y la publicación terminal de confirmación toma ese mismo candado, de modo que ninguna versión puede publicarse cruzando la lectura de la puerta y una versión confirmada siempre responde su propio `409`. Solo un intento fallido o cancelado probadamente terminal (estados exactos `failed`/`canceled`) deja pasar el borrado del intento; cualquier otro estado del job — incluidos valores desconocidos heredados o un estado ausente — falla a salvo al `active`.
- Frontera de concurrencia de una sola vía (single Control Plane): el borrado acotado (comprobación completa más eliminación del registro), toda ruta de encolado manual (submisiones y despacho de retención, desde la revalidación del destino hasta la escritura duradera del job), la publicación terminal de confirmación y las escrituras de metadatos (`POST`/`PATCH`, y la revalidación de almacenamiento asociada) comparten un único candado de ciclo de vida, `MANUAL_TARGET_LIFECYCLE_LOCK`, dentro del despliegue único; las escrituras de metadatos y el borrado toman además el mismo lock de escritura por instancia de servicio, siempre el candado de ciclo de vida primero y el lock de escritura después (el mismo orden en todas las rutas, sin inversión posible), de modo que ningún `PATCH` concurrente puede leer el registro, observar el borrado y resucitarlo con un upsert posterior. El candado nunca se mantiene mientras se espera un resultado de worker (la subida devuelve en cuanto el job queda duradero; la espera acotada de descarga ocurre fuera de todo encolado). Así, ningún entrelazado puede borrar un destino en uso ni encolar contra un destino ya borrado; en el modo SQLite la comprobación y la eliminación del registro son conexiones dedicadas separadas (una por tabla dedicada) y NO un intento único multi-tabla: la serialización la da el candado compartido del proceso, no una transacción SQL cruzada; un despliegue multi-instancia necesitaría además serialización entre instancias, que el despliegue único no tiene.


Las respuestas de listado y detalle también tratan una denegación a nivel de servicio de lectura como `403 {"error": "forbidden"}` en lugar de un error interno. Todas las respuestas de este API llevan `Cache-Control: no-store` y `HEAD` solo entrega `Content-Length`. La serialización nunca incluye rutas de repositorio, referencias o valores de secretos ni listas de acceso fuera del alcance del actor. Las aplicaciones construidas sin el servicio de targets manuales mantienen un único `404` acotado en estas rutas sin alterar el comportamiento del resto del API.

#### Version history, authorized downloads and retention (T5)

Cuatro rutas de sesión y tres rutas firmadas de worker completan la superficie de versiones manuales. Todas comparten la serialización acotada de la transferencia y nunca persisten ni registran contenido.

- `GET /api/v1/manual-backup-targets/{id}/versions`: historial de versiones `confirmed` de ese target, ordenado de más reciente a más antiguo. La autorización es exactamente la puerta de lectura T7 (`view_target`): un administrador ve cualquier target, un miembro ve el suyo (incluidos targets deshabilitados, cuyas versiones siguen siendo legibles) y un no miembro o un target ausente responden el mismo `404 {"error": "manual backup version not found"}` con `no-store`. Cada elemento lleva solo `job_id`, `filename`, `uploader`, `submitted_at`, `confirmed_at`, `change_ticket`, `note` y `snapshot_short_id` (los primeros ocho caracteres del ID de Restic); nunca incluye `snapshot_id` ni identidades de repositorio.
- `GET /api/v1/manual-backup-targets/{id}/versions/{job_id}`: devuelve los mismos campos de metadatos para una sola versión confirmada del destino, más el `snapshot_id` completo de Restic. Usa la misma puerta de lectura T7 y `no-store`; un no miembro, destino ausente, versión pendiente o versión que no corresponda a ese destino obtiene el mismo `404 {"error": "manual backup version not found"}`. `HEAD` devuelve el estado y las cabeceras sin cuerpo. No se consulta el repositorio ni se leen bytes del respaldo.
- `GET /api/v1/manual-backup-targets/{id}/submission-status`: proyección de solo metadatos del intento de escritura manual más reciente visible en el target, sin estado duradero y con `no-store`. La autorización es exactamente la misma puerta de lectura T7 y `404` uniforme del historial (`404 {"error": "manual backup version not found"}` para un no miembro, un target ausente o una aplicación sin el servicio). Con autorización responde `200` con exactamente `{"status": ...}` y ningún otro campo: `null` cuando no hay intento visible; en otro caso el token estático `pending`, `running`, `confirmed`, `failed` o `unconfirmed` de la asociación entre el registro de submission más reciente de la metadata de versiones y su job `manual_backup.write`. El administrador observa el intento más reciente del target sea cual sea el uploader; cualquier otro miembro autorizado solo sus propios intentos, sin exponer nunca submissions ajenas. El resultado lo decide la versión confirmada registrada, nunca el éxito del job: un job exitoso sin confirmación persiste como `unconfirmed`; un job ausente o incompatible falla a salvo como `unconfirmed` y jamás como `confirmed`. No se envían ids de job, nombres de archivo, snapshots, credenciales ni logs del intento.
- `GET /api/v1/manual-backup-targets/{id}/versions/{job_id}/download`: descarga de la versión confirmada con los bytes exactos. Antes de despachar nada el servicio revalida la identidad del repositorio T7 y la compara en tiempo constante con el fingerprint registrado de la confirmación; un almacenamiento cambiado responde `409 {"error": "manual backup repository configuration changed"}` sin crear ningún job. El éxito responde `200` `application/octet-stream` con `Content-Disposition: attachment` y el nombre de archivo original de la versión, `Cache-Control: no-store` y la longitud exacta. Los bytes viven solo en un carril volátil en memoria (máximo dos entradas por proceso, cada una acotada al techo compartido de exportación, caducidad perezosa) y se descartan exactamente al servirlos: ni la base de datos, ni los resultados de jobs, ni los registros de auditoría, logs o correos contienen los bytes o un campo `b64_content`. Un dump que falla, un worker que no responde y los límites agotados responden el `503` estático `{"error": "manual backup version download failed"}` (o `{"error": "manual backup download capacity is busy"}` para la capacidad) — un dump fallido nunca publica ni sirve nada y las versiones siguen intactas.
- `POST /api/v1/manual-backup-targets/{id}/retention-run`: solo administradores (rol insuficiente: `403`; target ajeno o ausente: `404`). Solo se despacha un job de retención manual cuando el target tiene una retención configurada (`400` con el mensaje fijo `manual backup target has no retention policy configured` en otro caso), nunca se habilita silenciosamente y nunca se ejecuta por el scheduler de targets heredados; responde `202 {"job_id": ...}`. Los `forget_args` del job se construyen con la maquinaria de retención existente (`build_restic_forget_command`) sobre la política del target; el payload duradero del job solo contiene `manual_target_id` y `forget_args` — nunca credenciales, bytes ni valores de repositorio.
- `POST /api/v1/workers/{worker_id}/manual-backup-versions/{job_id}/dump`: claim firmado del worker asignado para el lease en vivo del job `manual_backup.version_dump`. El cuerpo crudo acotado (4 KiB) es exactamente `{"lease_token": ...}` y sus bytes se verifican con la identidad HMAC del worker antes de analizar el JSON. La puerta verifica comando, estado, worker propietario, token en tiempo constante, deadline estrictamente futuro, versión confirmada y target vinculado al mismo worker, y revalida el fingerprint T7 en el instante del claim (un almacenamiento cambiado es el mismo `404`). El éxito responde `200` con el `snapshot_id` confirmado en el cuerpo y el entorno transitorio por lease en la cabecera acotada `X-Manual-Backup-Environment` (mismo canal que la export de escritura); una resolución fallida es el `503` estático sin eco y sin registro en logs.
- `POST /api/v1/workers/{worker_id}/manual-backup-versions/{job_id}/result`: subida firmada de los bytes volcados. El cuerpo acotado de octetos (techo compartido) va acompañado del token de lease solo en la cabecera acotada `X-Manual-Backup-Metadata`; rechazos de encuadre (Transfer-Encoding, longitudes no decimales o duplicadas) fuerzan el cierre seguro del stream, un cuerpo sobre el techo responde `413` sin transmitir datos de más, y los gates fallidos son el mismo `404` uniforme sin consumir nada. Los bytes entran en el carril volátil por job (una entrada viva por job: una oferta repetida responde `503`) y de ahí únicamente al handler de descarga que espera por ese job.
- `POST /api/v1/workers/{worker_id}/manual-backup-jobs/{job_id}/environment`: claim firmado del entorno por lease para un job de retención manual en vivo. El payload debe identificar un target manual existente y habilitado vinculado al mismo worker; el entorno resuelto viaja solo en la cabecera `X-Manual-Backup-Environment` y jamás descansa en ningún estado durable.

El worker maneja `manual_backup.version_dump` y `manual_backup.retention` con flujos estáticos cerrados: reclamado por el poll duradero ordinario, obtiene sus parámetros y entorno por sus rutas firmadas bajo el lease, verifica con un único listado acotado (`restic snapshots --json`) que el snapshot confirmado sigue en el catálogo del repositorio (fallo estático inmediato si fue podado: Restic reintentaría internamente durante minutos la carga de un archivo de snapshot inexistente, frenando al worker), ejecuta `restic dump <snapshot_id> manual-export` con un tiempo de hijo acotado (o `restic forget` con los `forget_args` revalidados conservadoramente: solo `forget`, tokens acotados y seguros) con el entorno transitorio — materializando temporalmente la configuración de rclone a un archivo privado en el directorio temporal del sistema solo cuando el entorno aporta su contenido sin ruta — y publica los bytes únicamente por la subida firmada. El resultado terminal de ambos comandos es estático (`{"state": ...}` sin ningún campo de contenido), las líneas de log son frases fijas, un fallo es un único intento sin reintentos ni diagnósticos de Restic, y ni los bytes, las credenciales ni los argumentos entran en resultados, logs o payloads.

El carril volátil de descarga es estado por proceso: es válido únicamente para una única instancia del Control Plane (el worker reporta los bytes a la instancia que despachó el job; jamás se copia a disco ni a otro proceso). El límite aplicado por la política no borra versiones del historial: los registros de versiones confirmadas son metadatos duraderos; descargar una versión cuyo snapshot ya no existe falla cerrado con el `503` estático mientras su historial sigue listo. Las aplicaciones construidas sin el servicio de descargas mantienen las siete rutas uniformemente cerradas con el mismo `404` acotado, sin tocar el resto del API.

#### Execution

- `POST /api/v1/targets/{targetId}/backup`
- `POST /api/v1/targets/{targetId}/restore/dry-run`
- `POST /api/v1/targets/{targetId}/restore`
- `POST /api/v1/targets/{targetId}/snapshots/sync`
- `POST /api/v1/targets/{targetId}/retention/run`
- `POST /api/v1/targets/{targetId}/containers/stop`
- `POST /api/v1/targets/{targetId}/containers/start`
- `POST /api/v1/targets/{targetId}/containers/restart`

#### Jobs

- `GET /api/v1/jobs`
- `GET /api/v1/jobs/stats`
- `GET /api/v1/jobs/{jobId}`
- `GET /api/v1/jobs/{jobId}/logs`
- `POST /api/v1/jobs/{jobId}/cancel`

`GET /api/v1/jobs` siempre devuelve una página acotada y filtrada en el servidor: `{"items", "total", "limit", "offset"}`, donde `total` es el conteo tras aplicar filtros. Parámetros de consulta:

| Parámetro | Valor | Default |
|-----------|-------|---------|
| `limit` | entero `1..200` (valores mayores se recortan a 200) | `25` |
| `offset` | entero `>= 0` | `0` |
| `status` | `pending`, `in_progress`, `succeeded`, `failed`, `canceled` (se normalizan `running`/`cancelled`) | — |
| `command`, `trigger`, `target_id` | coincidencia exacta | — |
| `id` | prefijo del id del job (insensible a mayúsculas) | — |
| `target_worker` | texto de hasta 128 caracteres; busca por nombre o ID de target o worker (sin distinguir mayúsculas), antes de paginar | — |
| `started_from`, `finished_to` | timestamp ISO-8601 (`started_at >= from`, `finished_at <= to`) | — |
| `sort` | `submitted_at`, `started_at`, `finished_at`, `status`, `command`, `trigger`, `target_id`, `id` | `submitted_at` |
| `order` | `asc`, `desc` (desempate siempre por `id DESC`) | `desc` |

Cada job listado incluye `target_name` y `worker_name` legibles; si el registro asociado ya no existe, usa su ID. `target_id` conserva la coincidencia exacta para los clientes existentes. Un parámetro inválido responde `400 {"error": "invalid <param>: ..."}`.

La tabla de Jobs muestra ambos nombres en una columna: target destacado arriba y worker secundario debajo. Su campo de texto busca por cualquiera de los dos a través de `target_worker`, sin limitarse a la página visible; los demás filtros y el ordenamiento siguen independientes. El origen `manual_backups` se muestra como «Backups manuales» en la tabla y en el filtro Origen, separado de «Manual».

`GET /api/v1/jobs/stats` devuelve los agregados que usa el dashboard sin listar jobs: `{"total", "by_status": {status: count}, "by_day": [{"date", "total", "success", "failed"}]}` para los últimos 7 días calendario según `started_at`. El parámetro opcional `tz_offset` (minutos respecto a UTC, `-840..840`) desplaza el corte de día al huso del cliente.

Los agregados se leen de una proyección compacta interna `job_stats_facts` (`job_id`, `status` normalizado, `started_at`), mantenida atómicamente con cada escritura de la tabla `jobs` mediante triggers (`INSERT`/`UPDATE OF status, started_at`/`DELETE`; `cancelled` se normaliza a `canceled`). Los jobs y logs originales no se podan, mueven ni reescriben. Las bases de datos existentes se rellenan aditivamente una sola vez (marcador `job_stats_facts_backfill_done` en `schema_meta`, verificado dentro de `BEGIN IMMEDIATE` para que reinicializaciones no dupliquen totales) y llevan índices cubrientes sobre `(status)` y `(started_at, status)`. La forma de la respuesta, la ventana de 7 días, la semántica de `tz_offset` y la normalización de estados quedan intactas. En un corpus sintético local aislado (11.009 jobs mediante los métodos públicos del repositorio, filas anchas de ~4 KB) la lectura bajó de ~31 ms/query contra la tabla original a ~1,5 ms contra la proyección; la latencia de ~21 s reportada en producción no fue reproducible localmente; la proyección compacta es la primera parte de la optimización del dashboard; los snapshots persistidos y la cola de refresco se describen en la sección siguiente (tarea T2).

#### Snapshots de lectura del dashboard (read models)

Una vez agregados los snapshots persistidos y la cola de refresco (tarea T2): el Control Plane mantiene snapshots "last-good" del dashboard en la tabla `dashboard_read_snapshots` (`storage_key`, `kind`, `tz_offset_minutes`, `payload_json`, `generated_at`), gestionados por un único hilo de mantenimiento con una cola coalescente (por defecto cada 5 segundos; configurable con `CONTROL_PLANE_READ_MODEL_REFRESH_SECONDS`) que refresca solo las claves activas/cargadas y nunca crea jobs (ni de backup ni `stats.get`) ni toca la cola de trabajos del worker. Cada clave (`stats:<tz_offset>` o `targets`) admite como máximo un refresco pendiente o en curso; las lecturas concurrentes se coalescen.

Cada petición `GET/HEAD /api/v1/jobs/stats` y `GET/HEAD /api/v1/targets` respone en milisegundos desde RAM sirviendo el último snapshot bueno: no consultan jobs, targets, inventario, settings ni reconcilian leases, y no bloquean por un refresco en curso o una escritura en SQLite. Solo cuando todavía no existe ningún snapshot la respuesta es `503 {"error": "dashboard read model is warming up", "code": "read_model_warming_up"}` con la cabecera `Retry-After` (nunca se inventan datos vacíos ni se ejecuta un fallback costoso en línea). Los aciertos de caché conservan los cuerpos legados `{total, by_status, by_day}` y `{items}` intactos y añaden las cabeceras `X-Read-Model-Updated-At` (ISO-8601 UTC), `X-Read-Model-Age-Seconds` (segundos desde `generated_at`) y `Cache-Control: no-store`.

Los snapshots exitosos se persisten de forma atómica (un `INSERT OR REPLACE` por refresco) antes de publicarse en RAM; un refresco fallido (construcción o escritura) concluye su espera, conserva el último snapshot bueno y reintenta con cadencia acotada al intervalo de refresco, no en cada lectura. Al arrancar, el modelo hidrata los snapshots persistidos a RAM antes de servir (recuperación de reinicio, sin rebuilds ni recargas de página) y encola un primer refresco asíncrono de `targets` y del `tz_offset` por defecto sin bloquear el arranque. La validación `tz_offset` `-840..840` se conserva; las claves de huso se acotan con una LRU de 32 offsets, la expulsión poda el trabajo pendiente sin perder los refrescos del resto de claves y un resultado en vuelo de una clave expulsada nunca se republica.

`GET /api/v1/targets` usa la proyección solo cuando el read-model está configurado en la aplicación completa (`build_application`); en aplicaciones de prueba/minimal sin read-model configurado se conserva el comportamiento directo legado. Los endpoints de detalle y mutación de targets (creación, `PATCH`, `validate`, `stats`, etc.) siguen leyendo y validando contra el estado autoritativo en vivo; la vista de target compartida (volúmenes runtime, elegibilidad del worker y previsualización de cron) es el mismo builder tanto para rutas en vivo como para snapshots (`build_target_view`), y el refresco del dashboard no encola trabajos en la cola del worker.

#### Policies

- `GET /api/v1/policies/retention`
- `POST /api/v1/policies/retention`
- `GET /api/v1/policies/execution`
- `POST /api/v1/policies/execution`

#### Secrets y storage profiles

- `GET /api/v1/storage-profiles`
- `POST /api/v1/storage-profiles`
- `POST /api/v1/storage-profiles/{id}/validate`
- `GET /api/v1/secrets`
- `POST /api/v1/secrets`

#### Auditoría

- `GET /api/v1/audit/events`
- `GET /api/v1/audit/events/{eventId}`

## Protocolo Control Plane <-> Worker

### Recomendación

Comenzar con un modelo `pull` del worker para reducir complejidad de exposición de red:

- el worker abre sesión segura con el CP,
- reporta heartbeats,
- consulta comandos pendientes,
- ejecuta,
- reporta progreso y resultado.

Esto evita requerir conectividad entrante al worker.

### Canales

- `heartbeat`
- `inventory sync`
- `command fetch`
- `job status update`
- `log streaming`
- `credential rotation`

### Comandos lógicos mínimos

- `inventory.refresh`
- `backup.run`
- `restore.dry_run`
- `restore.run`
- `snapshots.list`
- `stats.get`
- `retention.apply`
- `containers.stop`
- `containers.start`
- `containers.restart`
- `worker.self_check`

## Integración con Docker

### Restricción clave

El acceso a Docker debe permanecer local al host.

### Responsabilidades del Worker Agent

- inspeccionar contenedores,
- inspeccionar mounts y volúmenes,
- resolver qué contenedores usan un volumen,
- ejecutar stop/start/restart,
- lanzar contenedores efímeros del runtime de backup,
- mapear labels y compose projects.

### Modo frío

Para `cold backup`:

1. descubrir contenedores asociados al target,
2. validar política,
3. detener contenedores,
4. esperar ventana de estabilización opcional,
5. ejecutar backup,
6. reiniciar contenedores,
7. validar health opcional.

### Modo caliente

Para `hot backup`:

- no se detienen servicios,
- se ejecuta backup según capacidad del target,
- pueden mantenerse hooks pre/post para dumps lógicos o flushes.

## Ejecución del runtime actual

### Decisión

No romper la compatibilidad del runtime actual.

### Estrategia

El worker traduce la configuración central a variables de entorno compatibles con la imagen existente:

- `BACKUP_STRATEGY`
- `RESTIC_REPOSITORY`
- `RESTIC_PASSWORD`
- `RCLONE_REMOTE`
- `BACKUP_ARCHIVE`
- `RESTORE_*`
- variables cloud
- mounts necesarios

### Resultado

La plataforma nueva actúa como orquestador y el runtime actual sigue siendo el motor de backup/restore.

### Contrato de ejecución nativa de backups

Un worker con `WORKER_RUNTIME=native` registra `runtime_type: "native"` y ejecuta los jobs en el host local del worker, sin Docker daemon ni API de Kubernetes. Para `backup.run`, el Control Plane entrega `filesystem_paths[]` como la lista explícita configurada en el target; el worker la pasa al motor como JSON (`BACKUP_SOURCES_JSON`) y no la divide por espacios, no reescribe rutas Windows, y no crea mounts bajo `/backup`.

Reglas de ejecución nativa:

- solo acepta targets `runtime_type: "native"` y `backup_mode: "hot"`;
- rechaza `volume_targets`, `runtime_volumes`, `pvc_names` y modo frío;
- usa la única estrategia admitida, `restic`, cuyo ejecutable viene incluido en los paquetes nativos;
- reporta claramente ejecutables faltantes (`restic`, `rclone`, etc.) mediante `worker.self_check` o el resultado del job;
- mantiene el ciclo existente de lease, progreso, cancelación, logs redactados y resultado del worker;
- soporta operaciones Restic de metadatos/retención existentes que usan el mismo contrato de comando validado;
- soporta `restore.dry_run` y `restore.run` cuando el payload incluye un destino explícito del host;
- no detiene contenedores, no usa Kubernetes y rechaza `RESTORE_STOP_CONTAINERS=true` para targets nativos.

### Contrato de restore nativo

Para targets `runtime_type: "native"`, el Control Plane exige `restore_target_path` o un default explícito equivalente antes de despachar `restore.dry_run` o `restore.run`. El destino se valida como ruta absoluta Linux, Windows con drive (`C:\\...`) o UNC (`\\\\server\\share\\...`), no puede contener traversal, no puede estar vacío y no puede apuntar dentro de los `filesystem_paths[]` fuente configurados. Las comprobaciones de contención son sensibles a mayúsculas en rutas Linux y no mezclan rutas Linux con Windows; en rutas Windows con drive o UNC son insensibles a mayúsculas para reflejar la semántica habitual del filesystem. El payload conserva `filesystem_paths[]`, usa `RESTORE_TARGET_PATH` con la ruta del host tal como fue autorizada, envía `RESTORE_READ_ONLY_PATHS=[]`, y no reescribe el destino ni las fuentes a `/backup`.

El worker nativo ejecuta el mismo motor local (`src.app.main`) con `BACKUP_RUNTIME_TYPE=native`, `BACKUP_SOURCES_JSON` y las variables `RESTORE_*`. Dry-run sigue siendo el valor seguro por defecto. Con `RESTORE_FORCE_OVERWRITE=false` (por defecto) el motor ejecuta el modo conservar: solo se restauran los elementos que faltan en el destino; archivos, directorios, metadatos y symlinks existentes no se siguen, se sobrescriben ni se borran, y no se exige confirmación destructiva. Con `RESTORE_FORCE_OVERWRITE=true`, `restore.run` mantiene la exigencia de confirmación explícita antes de limpiar o escribir. Cuando el destino coincide exactamente con uno de los `filesystem_paths[]` configurados (comparación sensible a mayúsculas en rutas Linux e insensible en rutas Windows con drive o UNC), "restaurar en la misma ruta": el motor valida primero con `restic ls` que la fuente existe como directorio en el snapshot, y restaura únicamente ese subárbol del snapshot en el destino (sin restaurar fuentes hermanas, sin anidar la ruta; Windows `C:\foo` se mapea a `/C/foo`; con UNC no hay representación confirmada y se falla de forma segura antes de cualquier mutación). Una fuente que sea un archivo se rechaza con error claro antes de la restauración. Con destino personalizado (distinto a las fuentes) que no es una raíz del sistema de archivos, el motor valida cada fuente configurada con `restic ls` (preflight acotado, antes de cualquier mutación) y extrae el contenido del subárbol del snapshot de cada fuente directamente dentro del destino, sin recrear componentes de la ruta grabada (la letra de unidad incluida); con varias fuentes configuradas se restauran todas al mismo destino y el destino no raíz sin `filesystem_paths[]` se rechaza de forma segura antes de mutar (`native_sources_required`). Solo cuando el destino es una raíz (la raíz POSIX `/`, una raíz de disco Windows como `L:\` o la raíz de un recurso UNC) se mantiene el layout de árbol completo grabado tal cual. La restauración de ownership POSIX en Windows se reporta como `ownership_unsupported` cuando se solicita mapping, en lugar de tratarse como un crash. En modo conservar, el mapping confirmado solo aplica ownership a los elementos recién restaurados, nunca a los archivos preservados. Docker y Kubernetes mantienen su comportamiento existente de mounts, `/backup`, `RESTORE_READ_ONLY_PATHS` y stop/start de contenedores donde aplique.

## Gestión de secretos

### Requisitos

- secretos cifrados en reposo,
- desencriptados solo cuando el job lo requiere,
- alcance mínimo por worker y target,
- rotación soportada,
- auditoría de uso.

### Tipos de secretos

- credenciales `restic`
- credenciales de nube
- `rclone.conf`
- SSH keys para SCP
- secretos HMAC de workers
- basic auth local
- secretos de sesión interna

### Manejo de `rclone.conf`

No tratar `rclone.conf` como archivo global del sistema.

Debe gestionarse como secreto versionado por:

- storage profile,
- target,
- o tenant lógico.

El worker debe materializarlo en archivo temporal para el job y destruirlo al finalizar.

## Retención y housekeeping

### Política central

La retención se define en el Control Plane y se aplica desde el worker usando `restic forget --prune`.

### Parámetros mínimos

- `keep_last`
- `keep_hourly`
- `keep_daily`
- `keep_weekly`
- `keep_monthly`
- `keep_yearly`
- `prune_after_backup`
- `check_after_prune`

### Recomendación operativa

Separar conceptualmente:

- política de creación de backups,
- política de retención,
- política de verificación.

## Restore

### Reglas

- todo restore real debe empezar con dry-run,
- todo restore destructivo debe requerir confirmación explícita,
- con «conservar archivos existentes» (`RESTORE_FORCE_OVERWRITE=false`) el restore no es destructivo: restaura solo lo que falta, no exige confirmación y no borra ni sobrescribe lo existente,
- el plan de restore debe mostrar:
  - snapshot seleccionado,
  - target path,
  - contenedores afectados,
  - modo frío/caliente,
  - ownership esperado,
  - layout seleccionado.

### Soporte requerido

- restore de snapshot Restic,
- restore desde artefactos soportados por runtime actual,
- `RESTORE_LAYOUT=auto`,
- `RESTORE_CHOWN`,
- `RESTORE_STOP_CONTAINERS`,
- validación posterior.

## UI del Control Plane

### Módulos principales

- Dashboard general.
- Fleet de workers.
- Inventario por host.
- Targets de backup.
- Jobs y logs.
- Snapshots y restores.
- Policies.
- Secrets y storage profiles.
- Auditoría.
- Configuración de autenticación.

### Vistas clave

#### Fleet

- worker status,
- versión,
- último heartbeat,
- cantidad de targets,
- errores recientes.

#### Targets

- compose project,
- volúmenes,
- modo frío/caliente,
- política aplicada,
- último backup,
- próximo backup,
- estado de salud.

#### Restore

- listado de snapshots,
- dry-run visible,
- diff lógico del plan,
- confirmación destructiva,
- seguimiento del job.

#### Backups manuales

La vista `#/manualbackups` abre el catálogo de destinos manuales en tarjetas. Cada tarjeta es un enlace completo, con foco visible de teclado, y muestra el nombre y el estado; para admin también muestra Almacenamiento, Retención y Usuarios, nunca el Worker. «Buscar por nombre» filtra al escribir y se combina con el filtro de Estado («Todos», «Habilitados», «Deshabilitados») sobre los destinos ya visibles para el usuario. «Limpiar filtros» restablece el catálogo; no encontrar coincidencias es distinto de no tener destinos. Solo los administradores ven el botón blanco «+ Agregar destino» en la esquina superior derecha: abre y cierra el formulario de creación en la misma página. Cada tarjeta navega a `#/manualbackups/{target_id}`, que muestra **solo** ese destino:

- enlace de regreso semántico «Todos los destinos manuales» hacia `#/manualbackups`,
- una única cabecera con el nombre del target y su estado; para targets habilitados, «+ Nueva versión» abre el formulario de archivo o texto pegado (límite de 16 MiB y «¿Qué cambió?» obligatorio; el ticket sigue siendo opcional),
- navegación de pestañas visible justo bajo la cabecera, solo para admin: «Historial» y «Configuración» son enlaces semánticos de ruta (`#/manualbackups/{target_id}` y `#/manualbackups/{target_id}/configuracion`) con la pestaña activa marcada con `aria-current="page"` — y solo una activa por vista; «Configuración» es el control conspicuo en blanco (superficie primaria), con un estado seleccionado (contorno de surface) distinto del foco de teclado (anillo), diseño responsive y foco visible,
- región de estado de la última subida (`#manualTargetSubmissionStatus`) fuera del formulario,
- una entrada por snapshot confirmado, con fecha, autor, archivo, nota de cambios y ticket si existe. La nota vacía de una versión histórica se muestra como «Sin nota registrada». Abrir la entrada lleva a `#/manualbackups/{target_id}/versions/{version_id}`, donde aparecen los metadatos, incluido el ID completo del snapshot de Restic, y las acciones «Ver contenido» y «Descargar», no en la lista,
- la vista por defecto (`#/manualbackups/{target_id}`) conserva únicamente la subida, la región de estado y el historial de snapshots; la gestión admin ya no vive colapsada ahí,
- la pestaña «Configuración» (`#/manualbackups/{target_id}/configuracion`, solo admin) renderiza un panel que ocupa el ancho disponible de la vista, con valores cerca de sus etiquetas y un formulario de dos columnas que se apila en pantallas estrechas. Solo contiene la gestión del destino: las etiquetas legibles de almacenamiento y retención (nombres de perfil y política, «Perfil no disponible»/«Política no disponible»/«Sin política» cuando corresponde, nunca identificadores), el formulario de edición, la ejecución de retención y la zona de eliminación, con los mismos manejadores y permisos de antes, sin acordeón y sin historial, formulario de subida, región de estado ni lecturas de bytes. El interruptor «Habilitado» incluye una leyenda que explica que permite crear nuevas versiones al subir archivos o pegar configuraciones, y que el cambio se aplica con «Guardar cambios»; «Ejecutar retención» se muestra como una acción independiente, con su propia explicación. El botón principal «Guardar cambios» está en el encabezado de Configuración, como en Settings. Guardar desde la pestaña mantiene la vista en Configuración y escribe el resultado sobre el panel vivo (nunca un nodo obsoleto); entrar a la pestaña detiene el estado de la última subida vigente y sus respuestas tardías no tocan el panel.

Un destino ausente o fuera de alcance muestra el mismo estado vacío y un enlace de vuelta, también desde la pestaña de configuración. Un enlace profundo de un operador (no admin) a `#/manualbackups/{target_id}/configuracion` resuelve su historial normal, sin controles admin. Un hash profundo malformado (segmentos extra o nombre de pestaña distinto) resuelve de forma conservadora al historial normal, sin activar la pestaña admin. El listado y el detalle admiten enlaces directos y recarga; no se muestran credenciales, rutas de repositorio, identificadores de snapshots de Restic ni logs. Un destino deshabilitado conserva el historial en modo de solo lectura, con la misma pestaña de configuración para admin.

##### Perfiles autorizados y acceso del Lector

Al agregar un destino, «Perfiles autorizados» permite elegir Operador, Lector o ambos. Sin selección, el destino queda accesible solo para administradores. Cada miembro actual o futuro de un perfil seleccionado puede acceder también al historial existente; sus acciones siguen limitadas por su rol. En la tarjeta y en «Configuración», el administrador ve los nombres de los perfiles o, en un destino heredado, los usuarios autorizados.

Guardar otros ajustes no convierte un destino heredado ni cambia los permisos por usuario. Para convertirlo, activa «Autorizar por rol», elige los perfiles y guarda los cambios. Al guardar, los perfiles reemplazan los permisos por usuario; no se combinan.

Para el Lector, «Backups manuales» aparece en el menú solo si el servidor devuelve al menos un destino a su alcance. Los enlaces directos respetan ese alcance: un destino ajeno y uno inexistente se ven igual, y un enlace a «Configuración» de un destino autorizado abre su historial sin controles de administración. El Lector puede consultar snapshots, ver su contenido y descargarlos, incluso si el destino está deshabilitado. No ve permisos de acceso, creación o edición del destino, ejecución de retención, eliminación, controles de subida ni el estado de la última subida. La subida y su estado siguen disponibles para el administrador y el operador según los permisos existentes.

##### Descarga exacta y vista previa de texto acotada

La descarga entrega los bytes exactos con la ruta autorizada por versión ya definida en el API (`GET /api/v1/manual-backup-targets/{id}/versions/{job_id}/download`); la UI no publica rutas nuevas. La vista previa se solicita solo al pulsar «Ver contenido» dentro del snapshot. El botón y un indicador de estado visible muestran «Cargando…» mientras se lee esa misma ruta del mismo origen. No se usa iframe, Blob URL, navegación remota, almacenamiento ni registro del contenido. La lectura se hace por streaming con un techo conservador de 512 KiB (el lector se cancela en cuanto se excede), decodifica UTF-8 estricto y rechaza con un mensaje seguro en español —dejando la descarga disponible— a los archivos binarios, con caracteres de control, demasiado grandes o con errores de carga; si el entorno no aporta un lector de stream no hay relevo con `arrayBuffer` (que leería sin techo) y la vista previa responde no disponible con la descarga intacta. El contenido se renderiza solo como texto (`textContent`) en la vista del snapshot, incluso para texto pegado sin extensión. Salir o abrir otro snapshot limpia la vista, aborta la lectura en curso y descarta respuestas tardías.

##### Estado de la última subida (separado del formulario)

La región `#manualTargetSubmissionStatus` vive fuera del formulario de subida y lee `GET /api/v1/manual-backup-targets/{id}/submission-status` (la proyección de solo metadatos del API; nunca ids de job ni otro campo). Al entrar o revisitar el detalle muestra el estado veraz del intento más reciente visible: `null` deja la región vacía; `pending`/`running` indican que la versión aparecerá en el historial cuando se confirme el respaldo (una subida en cola jamás se presenta como confirmada); `failed` declara que la subida no se guardó y que no se creó ninguna versión, pide revisar el almacenamiento del destino antes de volver a subir y nunca implica conocer la causa; `unconfirmed` declara que el resultado sigue sin confirmarse y que no hay versión nueva disponible; `confirmed` refresca el historial real. Antes de la lectura o el envío del archivo aparece un indicador indeterminado en esta región, sin porcentaje ni identificador de trabajo. Tras un `202`, la región muestra la cola de inmediato y reinicia un sondeo acotado para ese destino. Un error de envío se muestra en el formulario y conserva los datos; una respuesta tardía no modifica otro destino ni su sondeo. `pending`/`running` se sondean con un presupuesto corto y finito; al agotarlo o ante un error transitorio el sondeo automático termina y queda un botón «Actualizar» que reinicia ese mismo watcher acotado sin reenviar el formulario, sin reintentar la subida y sin modificar datos reales. Un fallo de red del estado nunca oculta versiones ya mostradas ni deja el historial sin resolver, no existen sondeos solapados, el `404` uniforme (detalle ajeno o ausente) detiene el watcher sin más refrescos, y salir de la ruta, re-renderizar el detalle o iniciar otra subida cancela el watcher vigente e ignora sus respuestas tardías.

## Autenticación y autorización

### Modos de autenticación

- `basic`
- `oidc`
- `saml`

### Recomendación

Priorizar `OIDC` para Entra ID si es viable, ya que simplifica integración moderna.

### Roles sugeridos

- `admin`
- `operator`
- `auditor`
- `viewer`

### Reglas RBAC

- solo `admin` gestiona auth, certificados y secretos globales,
- `operator` puede ejecutar backups/restores,
- `auditor` ve metadatos y auditoría, pero no ejecuta,
- `viewer` solo consulta estado.

## Auditoría

### Eventos que deben auditarse

- login/logout,
- cambios de configuración,
- alta/baja de workers,
- rotación de certificados,
- creación/modificación de secretos,
- ejecuciones manuales,
- restores,
- operaciones de stop/start/restart,
- cambios de políticas,
- accesos a material sensible.

### Contenido mínimo del evento

- actor,
- acción,
- recurso,
- timestamp,
- dirección origen,
- correlación,
- resultado,
- motivo o payload resumido.

## Observabilidad

### Métricas mínimas

- workers conectados,
- heartbeats fallidos,
- jobs por estado,
- duración por tipo de job,
- éxito/fallo de backups,
- éxito/fallo de restores,
- snapshots por target,
- drift de inventario,
- vencimiento de certificados.

### Logs

- logs estructurados por job,
- correlación por `job_id`,
- trazabilidad entre CP y worker.

## Estructura de código propuesta

### Estrategia de repositorio

Para minimizar riesgo, mantener el runtime actual y agregar dos módulos nuevos.

```text
src/
  app/                        # runtime actual de backup/restore
  control_plane/
    api/
    application/
    domain/
    infrastructure/
    auth/
    scheduler/
    ui_backend/
  worker_agent/
    api_client/
    application/
    domain/
    infrastructure/
    docker_runtime/
    job_runner/
```

### Responsabilidad por módulo

- `src/app`: motor actual reutilizado.
- `src/control_plane`: orquestación, metadatos, auth, secretos, auditoría, scheduler.
- `src/worker_agent`: bridge local hacia Docker y jobs de ejecución.

## Fases de implementación

### Fase 1

- modelo de datos base,
- registro de workers,
- heartbeat,
- inventario básico Docker,
- definición de targets,
- backup on-demand,
- scheduler central simple,
- logs y jobs.

### Fase 2

- snapshots list y catálogo,
- retención centralizada,
- storage profiles,
- secretos cifrados,
- `rclone.conf` gestionado,
- restore dry-run,
- stop/start de contenedores.

### Fase 3

- restore real guiado,
- validaciones post-restore,
- OIDC/SAML,
- RBAC completo,
- rotación de certificados,
- vistas de auditoría.

### Fase 4

- verificación automática de backups,
- aprobaciones operativas,
- políticas avanzadas por grupos,
- delegación multi-tenant si llega a ser necesaria.

## Riesgos y mitigaciones

### Riesgo 1: demasiada lógica nueva en el worker

Mitigación:

- reutilizar el runtime existente,
- mantener al worker como orquestador local, no como motor de backup.

### Riesgo 2: dependencia excesiva de `docker.sock`

Mitigación:

- acceso solo local,
- privilegios mínimos,
- separación clara entre CP y Worker,
- auditoría estricta.

### Riesgo 3: manejo inseguro de secretos

Mitigación:

- vault interno cifrado,
- materialización temporal,
- rotación,
- no hardcodear secretos ni salts.

### Riesgo 4: restores destructivos mal operados

Mitigación:

- dry-run obligatorio,
- confirmación explícita,
- auditoría,
- parada controlada de servicios,
- validación posterior.

## Decisiones recomendadas

### Decisión 1

Adoptar `OIDC` como modo preferido para Entra ID, dejando `SAML` como opción secundaria y `basic` como fallback parametrizable.

### Decisión 2

Usar modelo `worker pull` en la primera versión para simplificar conectividad y seguridad.

### Decisión 3

Mantener el runtime actual del proyecto como motor único de backup/restore en lugar de crear un segundo motor.

### Decisión 4

Modelar `rclone.conf` como secreto versionado y no como archivo estático desplegado manualmente.

## Entregable de siguiente paso

Con esta especificación, el siguiente trabajo debe ser:

1. crear el modelo de dominio del `Control Plane`,
2. crear el esqueleto del `Worker Agent`,
3. definir los contratos API,
4. implementar enrolamiento seguro,
5. integrar la ejecución del runtime actual como job remoto.
