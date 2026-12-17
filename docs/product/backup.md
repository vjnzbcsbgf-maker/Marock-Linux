# Copia de seguridad cifrada de la persistencia

Estado: backend implementado (`apps/rootfs/usr/local/lib/marock/backup.py`)
con tests; falta cablearlo en `marock-agentd` y la página GUI en
Marock Control Center (especificación al final). Sin push de esta nota:
el integrador decide cuándo entra.

## Por qué

La persistencia de Marock vive en una sola USB cifrada. Si la USB se
pierde, se rompe o la contraseña se olvida, los datos se pierden: no
hay puerta trasera ni recuperación. Una copia cifrada en un **segundo
dispositivo** es la única red de seguridad real. Regla práctica:
**3-2-1** — 3 copias, 2 dispositivos distintos, 1 fuera de casa
(p. ej. otra USB en un cajón distinto o con una persona de confianza;
el cifrado hace seguro entregarla a terceros).

## Diseño

Pipeline en streaming, **sin archivo temporal en claro en ningún
momento**:

```
persistencia desbloqueada → tar (en proceso) → cifrador → USB destino
```

Dos cifradores, elección explícita, nunca degradación silenciosa:

| Backend | Cuándo | Clave |
|---|---|---|
| **age** (preferido si está instalado) | `age -r age1…` a clave pública | La identidad privada **no** necesita estar en la USB de Marock; se guarda aparte. Restaurar exige el archivo de identidad. |
| **GPG simétrico** (siempre: Tails trae GnuPG) | AES-256, S2K modo 3, SHA-512, conteo S2K máximo, sin compresión, sin caché de clave | Frase de paso **distinta** de la de arranque y de la de persistencia, ≥14 caracteres con la misma política de fuerza del resto de Marock. Viaja por keyfile temporal 0600 borrado con ceros; nunca en argv ni en logs. |

El modo `age -p` (frase por tty) no se usa a propósito: el daemon no
puede conducirlo de forma segura.

Cada archivo `marock-backup-AAAAMMDD-HHMMSS.tar.age|.gpg` lleva dentro,
como primer miembro, `marock-backup-manifest.json`: SHA-256 y tamaño
por archivo, fecha UTC, versión de formato. **Sin hostname, sin
usuario, sin identificadores de máquina**: el manifiesto no debe
desanonimizar a nadie.

### Qué se incluye y qué no

- Se incluye todo el volumen de persistencia desbloqueado
  (`Persistent/`, `dotfiles/`, `marock/` y cualquier otra carpeta),
  incluidos symlinks relativos seguros.
- Se excluyen cachés y papelera (`.cache`, `Trash`, …), sockets,
  FIFOs, dispositivos y symlinks absolutos.
- Los nombres de archivo van **dentro** del cifrado: quien tenga el
  archivo solo ve tamaño total y fecha de modificación.

### Seguridad de la restauración

Restaurar es la operación peligrosa (un archivo manipulado no debe
escribir fuera ni pisar datos buenos):

1. Miembros con rutas absolutas, `..`, tipos device/fifo o symlinks
   que escapan del destino → **rechazados**.
2. Se extrae a un directorio staging dentro del destino; solo se
   mueve a su sitio cuando el descifrador termina con éxito **y**
   todos los SHA-256 del manifiesto coinciden.
3. Frase incorrecta o archivo corrupto/manipulado → el destino queda
   intacto (staging se borra).
4. Si ya existen archivos, exige confirmación explícita
   `confirm="RESTAURAR"`.

### Seguridad de la creación

- El destino **no** puede estar dentro del propio volumen de
  persistencia (respaldar dentro de lo respaldado no protege de nada):
  debe ser un segundo dispositivo.
- Nunca sobrescribe un backup existente; escribe a `.part`, fsync,
  renombrado atómico, modo `0600`.
- Comprueba espacio libre antes de empezar.
- Rotación `prune(keep=N, confirm="PODAR")`: borra solo archivos que
  cumplen el patrón estricto de nombre Marock, conserva los N más
  recientes.

## Uso previsto (GUI)

Página «Copia de seguridad» en Marock Control Center:

1. Estado: persistencia desbloqueada o no, tamaño estimado, backend
   disponible (age/gpg).
2. Elegir destino (segunda USB), frase de respaldo ×2 **o** pegar
   destinatario `age1…`.
3. Crear → mostrar ruta, tamaño y SHA-256 del archivo resultante.
4. Verificar (descifra y comprueba hashes sin extraer) y Restaurar
   con las advertencias de este documento verbatim.

Acciones daemon a añadir por el integrador (ya especificadas en el
docstring de `backup.py`): `backup_status`, `backup_create`,
`backup_verify`, `backup_list`, `backup_restore`, `backup_prune`.

Equivalente manual de emergencia (sin Marock, en cualquier Linux):

```sh
# GPG
gpg --decrypt marock-backup-*.tar.gpg | tar -tvf -   # listar
gpg --decrypt marock-backup-*.tar.gpg | tar -xvf -   # extraer
# age
age -d -i identidad.txt marock-backup-*.tar.age | tar -xvf -
```

El formato es tar estándar cifrado con herramientas estándar: el
respaldo **no** depende de que Marock siga existiendo.

## Límites honestos

- **Copia completa siempre**: sin incremental ni deduplicación. Con
  persistencias grandes tarda y ocupa lo que ocupa; la rotación con
  `prune` controla el crecimiento.
- **Un backup no probado no es un backup**: verificar con
  `backup_verify` tras crear y hacer una restauración de prueba de
  vez en cuando. La GUI debe decirlo así.
- Si se pierden la USB **y** la frase/identidad del respaldo, los
  datos son irrecuperables por diseño. Guardar la frase en papel,
  separada de ambas USB.
- El backend no puede detectar que reutilizaste la frase de arranque
  o de persistencia (no las almacena): la separación de frases es
  responsabilidad del usuario; la GUI debe advertirlo.
- `age` puede no venir en la imagen base de Tails; si no está, el
  backend lo dice y ofrece GPG, nunca finge. Empaquetar age en la
  imagen es decisión del integrador (tamaño/procedencia).
- El texto plano existe en RAM (pipes) y en el volumen ya
  desbloqueado durante la operación; un equipo comprometido en ese
  momento está fuera del alcance, como en el resto de Marock.
- La fecha del nombre de archivo usa el reloj del sistema (en Tails,
  UTC y puede estar desplazado antes de sincronizar Tor): es una
  etiqueta, no una prueba de tiempo.

## Tests

`tests/apps/test_backup.py` (15 tests): roundtrip real con GPG
(crear/verificar/listar/restaurar, nombres y contenido no visibles en
el cifrado, modo 0600, exclusión de cachés), frase incorrecta sin
tocar destino, colisión sin confirmación, destino dentro de la
fuente rechazado, frases débiles rechazadas, age simulado que
registra argv (verifica `-r` y que ninguna frase viaja en argv),
archivo malicioso con path traversal y rutas absolutas rechazado,
hash de manifiesto manipulado rechazado, y poda solo por patrón.
Nota: en la VM de desarrollo cada invocación `gpg` tarda ~1,5 s
(arranque de agente), la suite completa tarda ~45 s ahí; en CI
debería ser mucho más rápida.
