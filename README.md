# Vaultline

Vaultline provides centralized backup and restore for Docker volumes, Kubernetes
PVCs, and explicit native filesystem paths, with a **Control Plane + Workers**
architecture, web UI, Restic/Rclone support, and cold or hot backups.

[Back up GitHub and Azure Repos directly from the Control Plane](doc/git-mirror.md)
without registering a worker.

![UI Showcase](doc/ui-showcase.png)

## Características principales

- **Arquitectura Control Plane + Workers**: UI centralizada para operar backups
  y restores de múltiples hosts desde un solo lugar
- **Workers auto-descubren** los compose projects y volúmenes vía `docker.sock`
- **Backup frío (cold)**: detiene los contenedores del target durante el backup
  y los reinicia después, para garantizar consistencia
- **Restore frío (cold)**: detiene solo los contenedores que montan los volúmenes
  del target, restaura, y los reinicia
- **Restic**: backups eficientes, deduplicados e incrementales
- **Rclone**: upload a cualquier cloud provider (Google Drive, OneDrive, S3, Dropbox, etc.)
- **Múltiples backends de almacenamiento**: local, S3, SCP, Rclone
- **Secretos cifrados** gestionados desde la UI
- **Retention policies** configurables por target
- **Snapshots** con exploración y restore selectivo
- **Multi-arch**: imágenes para `linux/amd64` y `linux/arm64`

## Arquitectura

```mermaid
graph TB
    CP["Control Plane<br/>ghcr.io/danielrondongarcia/vaultline-control-plane<br/>UI + REST API • SQLite + Job Queue<br/>service: control-plane • control_plane_state:/data<br/>network: docker-volume-backup-control-plane_default"]
    ST[("Shared storage<br/>Restic • S3 • Rclone • Local • SCP")]

    subgraph DOCKER["Docker worker / runtime"]
        DW["Worker Agent<br/>ghcr.io/danielrondongarcia/vaultline-worker<br/>WORKER_RUNTIME=docker<br/>CONTROL_PLANE_URL=http://control-plane:8080<br/>/var/run/docker.sock"]
        DR["Runtime container<br/>ghcr.io/danielrondongarcia/vaultline<br/>docker.sock + target volumes<br/>read-only mounts<br/>label: docker-volume-backup.stop-during-backup"]
        DW -->|"launch + mount"| DR
    end

    subgraph KUBERNETES["Kubernetes Job / PVC runtime"]
        KW["Worker Deployment<br/>docker-volume-backup-worker<br/>app.kubernetes.io/name=docker-volume-backup-worker<br/>WORKER_RUNTIME=kubernetes • ns: backup-worker"]
        KJ["Kubernetes Job<br/>ghcr.io/danielrondongarcia/vaultline<br/>BACKUP_RUNTIME_IMAGE • explicit PVCs"]
        KW -->|"create Job"| KJ
    end

    subgraph NATIVE["Native worker / local engine"]
        NW["Native worker service<br/>VaultlineWorker (Windows MSI) / docker-volume-backup-worker.service (Linux .deb)<br/>WORKER_RUNTIME=native<br/>install, then vaultline-worker enroll once"]
        NE["Local engine<br/>explicit filesystem_paths[]<br/>worker state: /var/lib/docker-volume-backup or C:\ProgramData\Vaultline\worker"]
        NW -->|"run local engine"| NE
    end

    CP -->|"dispatch job"| DW
    CP -->|"dispatch job"| KW
    CP -->|"dispatch job"| NW
    DW -->|"result + logs"| CP
    KW -->|"result + logs"| CP
    NW -->|"result + logs"| CP
    DR -->|"backup / restore"| ST
    KJ -->|"backup / restore"| ST
    NE -->|"backup / restore"| ST

    style CP fill:#4f46e5,color:#fff,stroke:none
    style DW fill:#059669,color:#fff,stroke:none
    style KW fill:#059669,color:#fff,stroke:none
    style NW fill:#059669,color:#fff,stroke:none
    style DR fill:#d97706,color:#fff,stroke:none
    style KJ fill:#d97706,color:#fff,stroke:none
    style NE fill:#d97706,color:#fff,stroke:none
    style ST fill:#374151,color:#fff,stroke:none
```

### Flujo de un job

1. El operador dispara un backup/restore desde la UI del Control Plane.
2. El Control Plane encola el job y lo asigna al worker según `WORKER_RUNTIME`.
3. El worker prepara su rama: Docker monta `docker.sock` y los volúmenes; Kubernetes crea un Job con `PVCs` explícitos; el worker nativo pasa `filesystem_paths[]` al motor local.
4. En modo cold, Docker respeta `docker-volume-backup.stop-during-backup`; Kubernetes quiesce los workloads seleccionados. El runtime nativo es hot-only.
5. El runtime o motor local ejecuta el backup/restore (incluido `RESTORE_TARGET_PATH`) y usa el storage compartido: Restic, S3, Rclone, Local o SCP.
6. El worker reporta logs, snapshots, métricas y el resultado al Control Plane.
7. La UI del Control Plane actualiza el estado del job y queda disponible para la siguiente operación.

## Inicio rápido

### 1. Levantar el Control Plane

```powershell
$env:CONTROL_PLANE_PUBLISHED_PORT="18080"
docker compose -f deploy/control-plane/docker-compose.yml up -d --build
```

La UI queda en `http://127.0.0.1:18080/`.

<details>
<summary>Linux / macOS</summary>

```bash
CONTROL_PLANE_PUBLISHED_PORT=18080 \
docker compose -f deploy/control-plane/docker-compose.yml up -d --build
```
</details>

### 2. Levantar el Worker

```powershell
docker compose -f deploy/worker/docker-compose.yml up -d --build
```

El worker incluye un servicio `demo-app` (nginx) de ejemplo. Edita
`deploy/worker/docker-compose.yml` para añadir tus propios servicios con
sus volúmenes — el worker los descubrirá automáticamente vía `docker.sock`.

For hosts without Docker, follow the [packaged native worker guide](doc/control-plane-quickstart.md#worker-nativo-empaquetado-v2-seguro): install the Linux `.deb` or Windows `.msi`, then run `vaultline-worker enroll --control-plane-url <url> --bootstrap-token <token>` once as root or administrator. The UI renders the whole download → install → enroll → status block with the single-use token filled in, ready to paste; without `--bootstrap-token` the CLI falls back to a hidden prompt. The service starts and waits for enrollment. Native packages include Restic v0.19.1 and rclone v1.75.2 executables, installed at a stable path beside the worker (`C:\Program Files\Vaultline` or `/usr/lib/vaultline`); keep `rclone.conf` and repository credentials in separate secrets. The UI offers the packages and V2 secret.

Windows native-worker updates: install the first MSI that includes the stable launcher manually from elevated PowerShell. For later releases, run `vaultline-worker update` from elevated PowerShell; the launcher verifies the latest stable GitHub MSI against that release's `SHA256SUMS`, stops and waits for the `VaultlineWorker` service, then runs Windows Installer synchronously while streaming its log into the same console. The launcher remains stable across MSI upgrades; the replaceable runtime is updated underneath it.

Job duration: backups are not capped by a wall clock. A job stays `in_progress` for as long as the backup process keeps producing output; the worker only stops it when it is canceled, when it goes silent for `WORKER_RUNTIME_IDLE_TIMEOUT_SECONDS` (default 900, `0` disables), or when an explicit `WORKER_RUNTIME_TIMEOUT_SECONDS` is set (unset by default; restores keep their own 6-hour default). The failure reason (`runtime produced no output for N seconds` / `runtime timed out after N seconds`) is reported in the job result.

Windows troubleshooting: if an `rclone:` repository job fails with `rclone stdio connection already closed` and no `rclone:` stderr, Microsoft Defender's `Behavior:Win32/SuspRclone.A` detection is terminating rclone. Confirm with `Get-WinEvent` on the `Microsoft-Windows-Windows Defender/Operational` log (event Ids 1116/1117), then run `Add-MpPreference -ExclusionPath "C:\Program Files\Vaultline\rclone.exe"` from an elevated PowerShell (the UI install block already includes it). From this version the binaries live in `C:\Program Files\Vaultline`; earlier versions extracted rclone to a per-start `%TEMP%\_MEIxxxx` folder that no path exclusion could cover, so upgrade the MSI first. Details in the [quickstart](doc/control-plane-quickstart.md#defender-termina-rclone-a-mitad-del-backup).

### 3. Configurar el backup desde la UI

Abre `http://127.0.0.1:18080/`, inicia sesión y:

1. Crea un **secreto** (ej: `rclone.conf` o contraseña de Restic)
2. Crea un **storage profile** que referencie ese secreto
3. Crea un **target** seleccionando el worker y el compose project
4. Dispara un **backup** desde el botón de la UI

### Primer login

- Usuario: `admin`
- Contraseña inicial: `changeme`
- El sistema fuerza cambio de contraseña en el primer acceso

## Imágenes publicadas en GHCR

Si no quieres construir localmente, usa los composes `*.ghcr.yml`:

```powershell
$env:CONTROL_PLANE_PUBLISHED_PORT="18080"
docker compose -f deploy/control-plane/docker-compose.ghcr.yml up -d
docker compose -f deploy/worker/docker-compose.ghcr.yml up -d
```

Imágenes:

| Imagen | Uso |
|---|---|
| `ghcr.io/danielrondongarcia/vaultline-control-plane` | Control Plane (UI + API) |
| `ghcr.io/danielrondongarcia/vaultline-worker` | Worker (agente en el host de los servicios) |
| `ghcr.io/danielrondongarcia/vaultline` | Runtime de backup/restore usado internamente por el worker |

Cada imagen recibe los tags: `latest`, `{version}`, `{major}.{minor}`, `{major}`.

## Backup frío (detener contenedores)

Para garantizar backups consistentes de bases de datos u otros servicios
que escriben activamente, puedes detener los contenedores durante el backup.

Añade el label al contenedor que quieres detener:

```yaml
services:
  database:
    image: postgres:16
    volumes:
      - db-data:/var/lib/postgresql/data
    labels:
      - "docker-volume-backup.stop-during-backup=true"

  backup:
    image: ghcr.io/danielrondongarcia/vaultline
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - db-data:/backup/db-data:ro

volumes:
  db-data:
```

El runtime buscará los contenedores con ese label, los detendrá, hará el
backup, y los reiniciará.

## Backup con Restic y Rclone

```yaml
services:
  app:
    image: my-app
    volumes:
      - app-data:/data

  backup:
    image: ghcr.io/danielrondongarcia/vaultline
    environment:
      BACKUP_STRATEGY: restic
      RESTIC_REPOSITORY: rclone:myremote:/backups/docker-volumes
      RESTIC_PASSWORD: my-secure-password
      BACKUP_CRON_EXPRESSION: "0 2 * * *"
    volumes:
      - app-data:/backup/app-data:ro
      - ./rclone.conf:/root/.config/rclone/rclone.conf:ro

volumes:
  app-data:
```

Inicializa el repositorio Restic una sola vez:

```bash
docker run --rm \
  -v $(pwd)/rclone.conf:/root/.config/rclone/rclone.conf:ro \
  -e RESTIC_PASSWORD=my-secure-password \
  ghcr.io/danielrondongarcia/vaultline \
  restic -r rclone:myremote:/backups/docker-volumes init
```

## Restore

### Desde la UI

1. Ve a **Targets** → selecciona el target → **Snapshots**
2. Explora el contenido del snapshot (archivos y directorios)
3. Selecciona un snapshot y haz click en **Restore**
4. Marca **force overwrite** y opcionalmente **stop containers** (cold restore)
5. El restore detiene solo los contenedores que montan los volúmenes del
   target, restaura, y los reinicia

### Desde CLI (modo legacy)

```bash
# Dry-run para verificar qué se va a restaurar
RESTORE_MODE=true RESTORE_TARGET_PATH=/restore-target \
docker compose run --rm restore

# Restore real
RESTORE_MODE=true RESTORE_TARGET_PATH=/restore-target \
RESTORE_DRY_RUN=false RESTORE_FORCE_OVERWRITE=true \
docker compose run --rm restore

# Desde el contenedor backup en ejecución
docker compose exec backup /root/restore.sh
```

### Permisos y bases de datos SQLite

Si la app corre como non-root, usa `RESTORE_CHOWN=uid:gid` para que los
archivos restaurados tengan el owner correcto. Las bases SQLite necesitan
tanto el archivo como el directorio padre writables por el runtime user.

```bash
RESTORE_DRY_RUN=false RESTORE_FORCE_OVERWRITE=true \
RESTORE_CHOWN=1000:1000 \
docker compose run --rm restore
```

## Configuración

### Backup

| Variable | Default | Descripción |
|---|---|---|
| `BACKUP_STRATEGY` | `restic` | Solo se admite `restic` |
| `BACKUP_SOURCES` | `/backup` | Path de lectura (puede ser lista separada por espacios) |
| `BACKUP_CRON_EXPRESSION` | `@daily` | Expresión cron estándar |
| `BACKUP_ARCHIVE` | `/archive` | Directorio de archivo local |
| `BACKUP_CUSTOM_LABEL` | | Label custom para selectivamente detener/exec contenedores |
| `RESTIC_REPOSITORY` | | Repositorio Restic (requerido si `BACKUP_STRATEGY=restic`) |
| `RESTIC_PASSWORD` | | Password del repositorio Restic |
| `RESTIC_KEEP_DAILY` | `7` | Retención diaria (Restic) |
| `RESTIC_KEEP_WEEKLY` | `4` | Retención semanal (Restic) |
| `RESTIC_KEEP_MONTHLY` | `12` | Retención mensual (Restic) |
| `RCLONE_REMOTE` | | Remote path de Rclone para upload |
| `AWS_S3_BUCKET_NAME` | | Bucket S3 para upload |
| `AWS_ACCESS_KEY_ID` | | Access key de AWS (requerido para S3) |
| `AWS_SECRET_ACCESS_KEY` | | Secret key de AWS (requerido para S3) |
| `AWS_EXTRA_ARGS` | | Args extra para AWS CLI (ej: `--endpoint-url` para S3-compatible) |
| `SCP_HOST` | | Host remoto para SCP |
| `SCP_USER` | | Usuario SSH para SCP |
| `SCP_DIRECTORY` | | Directorio remoto para SCP |
| `TZ` | `UTC` | Timezone del runtime de backup; el scheduler del Control Plane usa `CONTROL_PLANE_TIMEZONE` |

### Control Plane

| Variable | Default | Descripcion |
|---|---|---|
| `CONTROL_PLANE_TIMEZONE` | `America/Bogota` | Zona IANA estable para evaluar cron y mostrar proximas ejecuciones. La UI nunca usa la zona horaria del navegador para el scheduler. |

### Restore

| Variable | Default | Descripción |
|---|---|---|
| `RESTORE_MODE` | | `true` para ejecutar restore once |
| `RESTORE_TARGET_PATH` | | Path donde se monta el volumen destino (read-write) |
| `RESTORE_SOURCE` | Latest | Source específico: path local, `s3://`, `scp://`, `rclone://`, o snapshot id Restic |
| `RESTORE_DRY_RUN` | `true` | `false` para restore real |
| `RESTORE_FORCE_OVERWRITE` | `false` | `true` para sobrescribir el target |
| `RESTORE_BACKUP_STRATEGY` | `BACKUP_STRATEGY` | Solo se admite `restic`; no se restauran archivos TAR |
| `RESTORE_STOP_CONTAINERS` | `false` | `true` para cold restore (detiene contenedores del target) |
| `RESTORE_CHOWN` | Archive ownership | `uid:gid` aplicado al target después del restore |

## Apagar los stacks

```powershell
docker compose -f deploy/control-plane/docker-compose.yml down
docker compose -f deploy/worker/docker-compose.yml down
```

## Documentación detallada

- [Notificaciones de backups fallidos](doc/backup-failure-notifications.md)
- [Control Plane — Guía completa](doc/control-plane-quickstart.md)
- [Control Plane — Especificación técnica](doc/control-plane-spec.md)
- [Despliegue del Control Plane](deploy/control-plane/README.md)
- [Despliegue del Worker + servicios](deploy/worker/README.md)

## Testing

### Versión de Python exacta

Todo el proyecto usa **una sola versión exacta de Python fijada en `.python-version`**
(actualmente `3.11.17`, con patch incluido). Docker, CI, los builds nativos y los
fixtures de integración leen la misma referencia; el script
`scripts/check_python_runtime.py` verifica el interprete, compila todo `src` en
memoria y arranca realmente el Control Plane en modo memoria antes de ejecutar
tests o publicar imágenes.

Para preparar el interprete local (`python 3.11.17`) y el `.venv` del proyecto,
usa una instalación gestionada por usuario, por ejemplo:

```bash
uv venv          # lee .python-version y crea .venv con esa versión exacta
```

En CI, `actions/setup-python` lee `python-version-file: .python-version`;
Docker y los builds nativos usan interpretes checksum-verified del mismo release.
La fijación no añade ni modifica ningún Python global del host: el proyecto solo
consume el interprete que exista en `.venv`.

Nota Windows: la base de zonas IANA (tzdata) se instala automáticamente con el
projecto (`tzdata; sys_platform == "win32"` en `requirements.txt`), ya que Windows
no incluye la base de zonas que necesita `zoneinfo`; en Linux/Docker la aporta el
sistema operativo.

### Ejecutar los tests

Los tests unitarios viven en [`tests/`](tests/):

```powershell
.venv\Scripts\python.exe scripts\check_python_runtime.py
.venv\Scripts\python.exe scripts\run_tests_silent.py
```

El ejecutor de Windows inicia la suite con una consola oculta para evitar ventanas
de los procesos que la heredan, mientras muestra los resultados en la terminal actual. Para pruebas
específicas, añade argumentos de unittest, por ejemplo:
`python scripts\run_tests_silent.py tests.test_ui_states -q`.

<details>
<summary>Linux / macOS</summary>

```bash
.venv/bin/python scripts/check_python_runtime.py
.venv/bin/python -m unittest discover tests
```
</details>

Los fixtures de integración siguen en [`test/`](test/) y se ejercitan con
`docker compose`, por ejemplo:

```bash
cd test/backing-up-locally/
docker-compose stop && docker-compose rm -f && docker-compose build && docker-compose up
```

## Releasing

El workflow **Create Release** en GitHub Actions maneja el tagging y publicación.

1. Ve a **Actions → Create Release → Run workflow**
2. Elige el bump type (`patch`, `minor`, `major`) y activa `prerelease` si la publicación es solo para pruebas.
3. El workflow:
   - Crea y push el Git tag
   - Genera el changelog desde el tag anterior
   - Crea el GitHub Release
   - Construye imágenes Docker multi-arch (`linux/amd64` y `linux/arm64`), paquetes Debian `amd64`/`arm64` e instaladores Windows `amd64`.
   - En un release estable, publica a GHCR con tags `latest`, `{version}`, `{major}.{minor}`, `{major}`.
   - En un prerelease, publica solo el tag exacto `{version}` para las tres imágenes; no mueve `latest`, los canales mayor/menor ni el release estable más reciente de GitHub. Para probarlo, fija la misma versión en CP, worker y runtime.

El prerelease conserva una versión numérica (por ejemplo `3.15.12`) compatible con el instalador MSI; GitHub lo marca como pre-release. Publica desde la rama que contiene los cambios: esto no fusiona esa rama con `master`. El tag anterior sigue siendo la referencia de rollback.

## Licencia

MIT
