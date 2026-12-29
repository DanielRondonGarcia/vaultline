# Control Plane — Despliegue Docker

Este directorio contiene el despliegue **solo del Control Plane**.

El Worker Agent se despliega por separado, junto con los servicios que se
quieren backupear, en `deploy/worker/`.

## Acceso local y Microsoft Entra ID (opcional)

El formulario local sigue disponible en `/login`. Antes de habilitar SSO, prueba una cuenta
administradora local de emergencia en una ventana privada. No cambies el volumen de datos.

En **Settings → Identidad y acceso**, un administrador puede guardar el proveedor y el secreto
sin reiniciar el servicio. La configuración guardada en SQLite tiene prioridad
sobre las variables de entorno. El secreto se cifra con la clave del Control Plane y no se devuelve
al navegador. Conserva la clave junto con el respaldo protegido de la base de datos.

Vaultline solo reconoce tres valores de rol de aplicación: `Vaultline.Reader` (lector),
`Vaultline.Operator` (operador) y `Vaultline.Admin` (administrador). No usa IDs de grupo.
Si guardaste asignaciones distintas en SQLite, SSO queda desactivado hasta que revises
los roles en Entra y lo actives de nuevo. Si usas variables de entorno, retira
`CONTROL_PLANE_ENTRA_GROUPS` y configura los roles en Entra antes de actualizar.

Para pruebas locales puedes usar HTTP únicamente con el nombre exacto `localhost`.
Por ejemplo, abre `http://localhost:18470` y registra
`http://localhost:18470/api/v1/auth/entra/callback` como URI Web. Usa el mismo nombre
al iniciar sesión y al regresar de Microsoft. La URL se completa automáticamente y es editable.

1. Publica el Control Plane mediante HTTPS. En el proxy, omite los parámetros de consulta
   del registro de acceso a la ruta de retorno: incluyen un código temporal. No registres cookies.
2. En Microsoft Entra, abre **Registros de aplicaciones → Nuevo registro** y selecciona solo
   este directorio. Agrega una plataforma **Web** con la URI exacta
   `https://vault.example.org/api/v1/auth/entra/callback` (sustituye el dominio).
3. Copia los identificadores del directorio y de la aplicación. En **Certificados y secretos**,
   genera un secreto e inyecta su **valor** como `CONTROL_PLANE_ENTRA_CLIENT_SECRET` desde
   el gestor de secretos del despliegue. No lo incluyas en Git ni en capturas de Compose.
4. En **Registros de aplicaciones → Vaultline → Roles de aplicación**, crea los tres roles
   para usuarios y grupos. Copia cada **Valor** desde Vaultline, respetando las mayúsculas.
5. En **Aplicaciones empresariales → Vaultline → Usuarios y grupos**, asigna el rol
   correspondiente a cada usuario o grupo. Ejemplo para Compose (valores ficticios):

```dotenv
CONTROL_PLANE_PUBLIC_URL=https://vault.example.org
CONTROL_PLANE_ENTRA_ENABLED=true
CONTROL_PLANE_ENTRA_TENANT_ID=11111111-1111-4111-8111-111111111111
CONTROL_PLANE_ENTRA_CLIENT_ID=22222222-2222-4222-8222-222222222222
```

Desde este directorio ejecuta `docker compose up -d --build --force-recreate control-plane`
para la compilación local. Para GHCR usa una imagen que incluya esta función y ejecuta
`docker compose -f docker-compose.ghcr.yml up -d --force-recreate control-plane`.
Prueba el acceso local y el botón de Microsoft con usuarios de cada perfil y uno sin asignar.
Si el token incluye varios roles reconocidos en `roles`, se aplica el de mayor privilegio:
**Administrador → Operador → Lector**, sin importar el orden ni si la asignación es directa
o por grupo. Sin un rol reconocido, se deniega el acceso.
La identidad `entra:<tenant-id>:<object-id>` no hereda permisos por correo o nombre local.
Vaultline solicita `openid profile`. El nombre y el correo se usan para mostrar la
sesión y registrar la actividad, nunca para autorizar. Si falta `email`, se muestra el
identificador de inicio de sesión cuando tiene formato de correo. Los registros HTTP,
los trabajos nuevos y sus informes de auditoría pueden contener datos personales:
limita su acceso y aplica la política de retención de tu organización.
Para los destinos manuales, usa la autorización por perfil o el identificador completo.

El flujo requiere una sola instancia: el estado temporal (5 minutos) y las sesiones de Entra
residen en memoria. El cierre de sesión revoca la sesión de Vaultline, no la de Microsoft.
Los roles se evalúan al iniciar sesión; la sesión vence al expirar el token o el plazo local,
lo que ocurra primero. Para recuperar acceso o invalidar todas las sesiones de Entra, configura
`CONTROL_PLANE_ENTRA_FORCE_LOCAL=true`, recrea el servicio e ingresa con la cuenta local.
Esta opción prevalece sobre la interfaz hasta que la retires y vuelvas a crear el servicio.
Los ensayos aislados con claves de prueba no sustituyen la validación en el directorio real.

## Archivos

- `docker-compose.yml`: construye localmente la imagen dedicada de
  `control-plane`.
- `docker-compose.ghcr.yml`: consume la imagen publicada en GHCR para
  `control-plane`.

## Comportamiento

- `control-plane`
  - ejecuta `python -m src.control_plane.main`
  - evalua las expresiones cron en `CONTROL_PLANE_TIMEZONE` (por defecto
    `America/Bogota`); usa una zona IANA valida y expone esa zona a la UI/API
  - persiste `control_plane.db`, `.control_plane.key`,
    `.control_plane.session.key` y `.control_plane.users.json` en un volumen
    Docker nombrado `control_plane_state`
  - publica la UI/API en el puerto definido por `CONTROL_PLANE_PUBLISHED_PORT`
    (por defecto `8080`) y mantiene `8080` interno dentro de la red del Compose
- `redis`
  - ejecuta Redis 7 para la cache acotada de metadatos de Snapshot Explorer v2,
    con AOF en el volumen nombrado `snapshot_explorer_redis`
  - conserva las entradas hasta 86400 segundos (24 horas) por defecto; el Worker
    aplica ese TTL con un maximo de 86400 segundos y una cardinalidad maxima de
    1000 entradas por target y repositorio
  - mantiene `maxmemory 128mb` con politica `allkeys-lru`: la persistencia AOF y
    el volumen no evitan la expiracion, la eviccion por memoria ni los limites de
    cardinalidad
  - solo es accesible dentro de la red del Compose; el Worker lo alcanza como
    `redis:6379` a través de la red compartida

## Red compartida con el Worker

El Compose del Control Plane crea una red llamada
`docker-volume-backup-control-plane_default`. El Compose del Worker se conecta
a esa red como red externa, por lo que el Worker alcanza al CP por el nombre del
servicio `control-plane` sin necesidad de exponer el puerto del CP al host.

Por eso el valor por defecto de `CONTROL_PLANE_URL` en el Worker es
`http://control-plane:8080`.

El Worker usa por defecto `redis://redis:6379/0` para las lecturas de metadatos
del explorador. Para desactivar Redis explícitamente, conserva la variable vacía
al levantar el stack del Worker:

```powershell
$env:SNAPSHOT_EXPLORER_REDIS_URL=""
docker compose -f deploy/worker/docker-compose.yml up -d --build
```

Si Redis no está disponible, está mal configurado o se desactiva, el Worker
continúa leyendo directamente de Restic y el Control Plane mantiene su catálogo
SQLite; una lectura ordinaria no depende de Redis.

> Nota: el servicio `demo-app` del Compose del Worker usa un **bind mount**
> (`./demo-app-data`), no un volumen nombrado. El Worker detecta igualmente el
> compose project y sus rutas, pero tenlo en cuenta al añadir tus propios
> servicios: los bind mounts y los volúmenes nombrados se reportan de forma
> distinta en el inventario.

## Arranque

```powershell
$env:CONTROL_PLANE_PUBLISHED_PORT="18080"
docker compose -f deploy/control-plane/docker-compose.yml up -d --build
```

Para cambiar la zona del scheduler, define una zona IANA antes de arrancar el
stack, por ejemplo `America/Bogota`, `America/New_York` o `UTC`:

```powershell
$env:CONTROL_PLANE_TIMEZONE="America/Bogota"
docker compose -f deploy/control-plane/docker-compose.yml up -d --build
```

Una zona invalida impide que el Control Plane arranque para evitar ejecutar
backups en una hora distinta de la configurada.

## Mantenimiento de logs de jobs (opcional)

El mantenimiento de logs esta **desactivado por defecto**; se activa en la UI
(Settings → Cuota → Compresión y retención). La compresión funciona siempre;
la retención y la cuota tienen controles independientes.

1. **Haz un backup de `control_plane.db` antes de activarlo.** La politica
   elimina definitivamente los payloads de logs (el borrado es irreversible);
   nunca elimina jobs, resumenes, snapshots ni backups.
2. Los logs de jobs terminados mas viejos que "dias de archivo" (por defecto
   30) se guardan comprimidos con Brotli (sin perdida): la lectura desde el
   visor de logs los descomprime al vuelo. **Las versiones de la UI
   anteriores no pueden leer logs archivados** sin restaurar su contenido
   original en la base de datos.
3. Los logs terminados mas viejos que "dias de retencion" (por defecto 90) se
   eliminan por politica. La cuota opcional (GiB) mide la suma de payloads de
   logs (metadatos, no el tamano del archivo SQLite): solo un uso
   **estrictamente mayor** que la cuota provoca aviso y eviction (si el uso
   llega exactamente a la cuota no se elimina nada); la eviction borra los
   logs terminados mas antiguos (incluso de menos de 30 dias) de uno en uno,
   reimidiendo el total compacto dentro de la misma transaccion y parando
   en cuanto el uso vuelve a <= cuota, por lo que nunca borra un lote entero
   si el exceso es menor que un log. La cuota vigente (y su vigencia) se
   releen dentro de la transaccion: una cuota desactivada no puede iniciar
   otro lote de borrado. Mientras se contabilizan los logs historicos la cuota
   es parcial/eventual (la eviction solo arranca cuando el exceso esta
   probado), y el aviso de cuota sigue visible aunque la eviction automatica
   deja el uso por debajo de la cuota.
4. No hay VACUUM automatico ni backfill de payloads completo en el arranque:
   el espacio liberado por la politica se **reutiliza** por SQLite y, cuando la
   base ya esta en modo incremental (toda base nueva de Control Plane, o una
   existente tras la conversion offline), el runtime devuelve paginas libres al
   disco por lotes acotados (ver "Recuperacion de espacio en SQLite" mas
   abajo); una base vieja sin preparar solo reutiliza paginas hasta convertirse.
5. Limites de escritura explicitos: cada pasada de mantenimiento abre una
   transaccion corta (`BEGIN IMMEDIATE`) que toca como maximo el tamano de
   lote configurado de filas SELECCIONADAS (25 por defecto, tope 200) con el
   busy timeout de 5 s; la seleccion de candidatos solo recorre metadatos
   compactos (no filas anchas de jobs) y la compresion nunca ocurre dentro
   del bloqueo de escritura. Si se desactiva el mantenimiento a media
   pasada, la siguiente pasada no se ejecuta; las fases de expiracion y
   compresion de la pasada en curso pueden terminar.
6. El **archivo automatico con Brotli** corre independientemente del
   interruptor de retencion y de la cuota (30 dias por defecto): arranca tras
   un retardo de cadencia normal en el arranque (nunca en linea durante el
   inicio) y solo comprime, nunca elimina. La retencion (paso 3) sigue siendo
   el opt-in explicito de borrado y la cuota tiene su propio interruptor de
   activacion; una cuota antigua dormida no comienza a eliminar sola tras la
   actualizacion.
7. **Limpieza histórica (irreversible):** en **Settings → Cuota**, elige la
   fecha de corte (UTC), pulsa **Revisar limpieza** y confirma con **Eliminar
   logs**. La tarjeta actualiza el avance cada 30 segundos mientras está
   visible y hay una limpieza pendiente. La petición aceptada guarda
   un estado acotado y persistente (corte, cursor ordenado, progreso) que
   continua por lotes automaticamente, incluso tras reiniciar el proceso, y
   tiene prioridad sobre el archivo, la retencion y la cuota mientras este
   pendiente. Cada lote es una transaccion corta que toca como maximo el
   tamano de lote de filas seleccionadas; la seleccion solo recorre
   metadatos compactos y los logs historicos sin indexar se alcanzan antes
   mediante el backfill acotado con marcador de completitud. No hace
   escaneos sincronos ni fabrica contadores historicos; peticiones invalidas
   o en conflicto dejan los logs byte-identicos. Mientras la indexacion
   compacta historica sigue incompleta, el prune no lee ni avanza su cursor
   y no elimina nada (los log descubiertos despues por el backfill en orden
   de id jamas quedan saltados por el cursor); el estado del prune y el
   progreso de indexacion (filas contabilizadas) se exponen en Settings y la
   tarjeta de UI los muestra. El corte usa estrictamente
   `finished_at < medianoche siguiente UTC`: los jobs terminados exactamente
   en la medianoche siguiente o en variantes ISO con zona horaria quedan
   retenidos, en ambos lados de la comparacion.

Si el Control Plane va a estar detrás de un proxy o con un dominio, define
también la URL pública para que los comandos del worker salgan correctos:

```powershell
$env:CONTROL_PLANE_PUBLIC_URL="https://backups.miempresa.com"
docker compose -f deploy/control-plane/docker-compose.yml up -d --build
```

## Retención de nonces de worker

El Control Plane retira automáticamente los nonces de workers con más de
**una hora** en el backend SQLite. Esa retención cubre toda la ventana de
validación de solicitudes firmadas, incluso para marcas de tiempo adelantadas.
El backend en memoria no cambia.

| Ajuste | Predeterminado | Límite |
| --- | --- | --- |
| `CONTROL_PLANE_WORKER_NONCE_MAINTENANCE_INTERVAL_SECONDS` | 30 s | 30–86400 s |
| `CONTROL_PLANE_WORKER_NONCE_MAINTENANCE_BATCH_SIZE` | 2000 registros | Hasta 5000 |

La primera pasada espera un intervalo. El mantenimiento procesa hasta cuatro
lotes por pasada y cede entre transacciones; no crea un índice sobre
`worker_nonces` ni recorre el historial al arrancar. Con los valores por defecto,
el máximo teórico es de unos 267 registros por segundo: 141 millones tomarían
cerca de 6–7 días en condiciones ideales. La E/S y la contención pueden alargar
el proceso. Los logs del Control Plane registran el número retirado por pasada.

Cada lote conserva en SQLite un límite de antigüedad que nunca retrocede.
La autenticación aplica ese límite en la misma transacción que reclama el
nonce. Una versión anterior no aplica ese límite: **no vuelvas a una versión
anterior sobre una base ya limpiada si el reloj del servidor ha retrocedido**.

SQLite reutiliza las paginas liberadas; con la base preparada en modo
incremental el Control Plane tambien las devuelve al disco por lotes
(ver la seccion siguiente). Si planificas una compactacion manual, haz antes
un respaldo consistente y comprueba el espacio disponible.

## Recuperacion de espacio en SQLite

El Control Plane devuelve automaticamente al disco las paginas que SQLite
marca libres, en lotes acotados: **toda base de datos nueva de Control Plane
nace en modo `auto_vacuum=INCREMENTAL`** y una base existente requiere una
**una sola conversion inicial programada**; despues de ella, la recuperacion
automatica funciona igual. El runtime nunca reescribe una base existente al
arrancar y el backend en memoria no cambia.

Camino rapido:

1. Arranca el Control Plane con una base nueva: ya esta preparada (no hace
   falta nada mas).
2. Si tu base es anterior, aplica la conversion offline una sola vez con la
   herramienta dedicada; el arranque lo avisa una vez en el log.
3. Comprueba la recuperacion: tras los borrados de mantenimiento, la cadencia
   libera lotes y el log registra **paginas logicas** liberadas y el **delta
   fisico real** del archivo (bytes medidos del archivo, no estimados).

Si `control_plane.db` crece, el mantenimiento de logs (retencion, cuota y
limpieza) marca paginas libres y el lane de recuperacion (arrancado tras el
bind y con la primera pasada retrasada un intervalo) compacta con
`PRAGMA incremental_vacuum(N)` cuando el mapa de paginas libres supera el
umbral; no ejecuta `VACUUM`, no cambia `journal_mode` ni hace checkpoints
WAL forzados.

| Ajuste | Predeterminado | Limite |
| --- | --- | --- |
| `CONTROL_PLANE_SQLITE_SPACE_RECLAIM_INTERVAL_SECONDS` | 60 s | 60-86400 s |
| `CONTROL_PLANE_SQLITE_SPACE_RECLAIM_MIN_FREE_PAGES` | 64 paginas | 1-65536 |
| `CONTROL_PLANE_SQLITE_SPACE_RECLAIM_MAX_PAGES_PER_PASS` | 1024 paginas | 1-2000 |
| `CONTROL_PLANE_SQLITE_SPACE_RECLAIM_MAX_BYTES_PER_PASS` | 16 MiB | 1-256 MiB |

Cada pasada se acota dos veces: por el tope numerico de paginas y por el
presupuesto de bytes (`paginas * page_size`, que protege contra tamaano de
pagina grandes); con el tamaño de pagina tipico de 4 KiB el predeterminado es
un tope superior de ~5.6 GiB/dia teoricos (1024 paginas por pasada de 60 s),
por lo que un inventario heredado de 25 GiB ya convertido se drena en dias, no
en meses (la E/S y la contencion alargan el proceso real). Para que esa
escritura nunca bloquee al resto, **cada pasada se parte en sub-lotes de
como maximo 256 paginas**; cada sub-lote es una unica adquisicion del
coordinador con una transaccion corta explicita que repite
`incremental_vacuum` mientras haya progreso (algunos motores SQLite devuelven
progreso parcial por consulta, acotado a un intento por pagina pedida) y
confirma al terminar o deshace completa en cualquier error. Entre sub-lotes
la conexion y el coordinador se liberan y hay una ceda interrumpible: un
stop corta la pasada entre sub-lotes sin forzar checkpoints. El busy timeout
de cada sub-lote es corto (1 s). Los limites conocidos:

- Metricas separadas: las **paginas logicas** liberadas son el delta real del
  mapa de paginas libres; el **delta fisico** se mide con el tamano del
  archivo antes/despues de cada pasada. El log reporta ambos.
- Los sub-lotes son gradualistas: una lista de paginas muy grande se drena en
  varias pasadas/sub-lotes separados por cadencia y cedas, no en una sola
  transaccion larga.
- La reduccion del archivo principal ocurre con el journal por defecto
  (DELETE); **la truncacion de archivos WAL no esta garantizada**: si la base
  opera en WAL, el encogimiento del `-wal` queda diferido a los checkpoints
  regulares y esta documentado asi de forma honesta.
- Los topes duros no aumentan (2000 paginas / 256 MiB por pasada).

Para bases de datos **existentes** (creadas antes de esta funcionalidad), la
conversion inicial fuera de linea esta descrita en
[`../../doc/sqlite-space-reclaim.md`](../../doc/sqlite-space-reclaim.md).

## Verificación rápida

Salud del Control Plane:

```powershell
curl http://127.0.0.1:18080/healthz
```

Primer login:

- usuario: `admin`
- contraseña inicial: `changeme`
- el sistema obliga a cambiarla en el primer acceso

```powershell
curl -c cp-cookie.txt -X POST http://127.0.0.1:18080/api/v1/auth/login `
  -H "Content-Type: application/json" `
  -d "{\"username\":\"admin\",\"password\":\"changeme\"}"
```

Listar workers una vez cambiada la contraseña:

```powershell
curl -b cp-cookie.txt http://127.0.0.1:18080/api/v1/workers
```

## Primeros pasos después del arranque

Tras levantar el Control Plane y el Worker y hacer el primer login:

1. **Cambiar la contraseña** del usuario `admin` (obligatorio en el primer
   acceso).
2. **Crear un secreto** `rclone.conf` (tipo `file`) con la configuración del
   remoto donde se guardarán los backups. Opcionalmente un secreto de tipo
   `env` con la contraseña de Restic.
3. **Crear un storage profile** que referencie el secreto anterior y defina el
   `RESTIC_REPOSITORY` y la estrategia de backend (`restic-rclone`).
4. **Crear un target** seleccionando el worker y el compose project. Los
   `volume_targets` y `runtime_volumes` se derivan automáticamente del
   inventario del Worker; asocia el storage profile y, si quieres, una política
   de retención.
5. **Disparar un backup** desde el botón de la UI del target y revisar el job
   resultante en la vista de jobs.

## Uso con imágenes publicadas en GHCR

```powershell
$env:CONTROL_PLANE_PUBLISHED_PORT="18080"
docker compose -f deploy/control-plane/docker-compose.ghcr.yml up -d
```

Imagen esperada:

- `ghcr.io/danielrondongarcia/vaultline-control-plane`

## Enrolamiento HMAC y transporte

Release mayor sin migración: configura desde cero y conserva el `WORKER_ID` explícito.
La UI genera el secreto HMAC; el CP guarda el digest y el worker persiste el
archivo `/data/worker_credentials.json` (`0600`). No hay registro abierto ni
certificados de cliente, CSR o fallback. HTTP local no es confidencial; para
remoto usa HTTPS server-only con `CONTROL_PLANE_CA_FILE`. Tras cinco fallos termina.

## Apagado

```powershell
docker compose -f deploy/control-plane/docker-compose.yml down
```

## Notas

- Si `8080` ya está ocupado en el host, publica el stack en otro puerto usando
  `CONTROL_PLANE_PUBLISHED_PORT`.
- Despliega el worker desde `deploy/worker/`; por defecto usa la red externa y
  `CONTROL_PLANE_URL=http://control-plane:8080`.
