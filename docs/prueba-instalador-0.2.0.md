# Marock Linux 0.2.0 experimental — hoja de prueba (Lenovo)

Imagen: `marock-linux-0.2.0-experimental-installer-amd64.img`
Base: Tails 7.19.1 (2026-12-17, kernel 6.12.122), verificada por SHA-256 +
OpenPGP. SHA-256 local de la .img: `6df3797a15d53816008252739d2fd9f691dfaa995265764420bbbe1b2a53ca41`
(el de GitHub Actions debe coincidir si la build es reproducible entre hosts).
Experimental, no auditada. Secure Boot **no** se afirma todavía (falta
enrolar la llave MOK de Marock).

## 1. Descarga y verifica
Descarga el artifact de la corrida de GitHub Actions (o la release
`v0.2.0-experimental` si la lanzaste manual) y verifica el SHA-256 contra
`SHA256SUMS` antes de grabar. En PowerShell:
`Get-FileHash .\marock-linux-0.2.0-experimental-installer-amd64.img`

## 2. Flashea
USB de **16 GB o más** (la imagen ocupa ~2.8 GB; el wizard usa el espacio
libre para las particiones cifradas). Rufus: selecciona el `.img` y escribe
en **modo DD** (con .img sí sale la elección). O balenaEtcher directo.
Todo lo que haya en la USB se borra.

## 3. Arranca
BIOS como está (UEFI, sin tocar Legacy). Menú de arranque con **F12**,
elige la USB Kingston. El menú GRUB dura **10 segundos** y la entrada por
defecto es **«Marock Linux (Normal Mode)»** — si no tocas nada, arranca
Normal, igual que Tails.

## 4. Primera vez: crea tu contraseña
Baja con las flechas a **«Marock First-Boot Setup (TTY wizard)»** y Enter.
Antes de que cargue el sistema verás una pantalla de texto (TTY):
1. Crea tu **contraseña única de arranque** (mínimo 14 caracteres, mejor
   una frase de 20+ con 3+ palabras; se escribe dos veces, sin eco).
2. Recovery slot opcional (recomendado; guárdalo fuera de la USB).
3. Persistencia cifrada opcional, con su propia contraseña (apagada por
   defecto).
4. Escribe `CREATE` para confirmar. Provisiona BOOT + SYSTEM cifrados
   (LUKS2) en el espacio libre y copia el sistema (~1.8 GB, unos minutos).
   No desconectes la USB ni apagues.
5. Al terminar: «SETUP COMPLETE», Enter y se apaga.

## 5. Arranque seguro
Enciende, F12, USB, y elige **«Marock Linux (Secure Mode)»**. GRUB te pide
la contraseña en TTY **antes del menú y del sistema**; con ella desbloquea
la partición BOOT cifrada y de ahí el sistema. Contraseña incorrecta =
no arranca, sin shell de rescate.

## Qué cuenta como éxito
- Menú GRUB con Normal preseleccionado y cuenta de 10 s.
- Wizard TTY crea la contraseña y termina en SETUP COMPLETE.
- Secure Mode pide contraseña y llega al Greeter; Wi-Fi y audio OK.

## Si algo falla, tráeme
Foto de la pantalla exacta donde se detuvo, qué entrada elegiste, y si el
wizard alcanzó a decir SETUP COMPLETE o en qué paso tronó. Si el wizard
falla, guarda el archivo `marock-wizard.log` que deja en la partición
MAROCKESP. No reintentes
el wizard si ya provisionó: avísame primero.
