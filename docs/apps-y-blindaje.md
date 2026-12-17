# Apps Marock y blindaje — qué se añadió y cómo funciona

> Estado: experimental, sin auditar. Sin etiqueta «stable» hasta que pasen
> las puertas del auditor final (arranque Secure físico en la Lenovo,
> pruebas negativas/de manipulación, MOK + Secure Boot, dm-verity +
> manifiesto firmado en la ruta Secure, segunda auditoría).

## Qué pidió Mario y dónde quedó

Todo lo pedido va dentro de la imagen, en **ambos** artefactos (imagen
instaladora `.img` y ISO remasterizada):

- **Apps en el menú GNOME** con herramientas GUI de privacidad y cifrado
  extremo, **wallpaper ML** (letras blancas grandes sobre fondo negro)
  por defecto vía dconf, **elegir red por app** (Tor / sin red),
  **desactivar cámara y micrófono a nivel sistema**, **Duress PIN** en
  app, **Anti-Chupón** y firewall: el árbol vive en `apps/rootfs/`
  (espejo del sistema de archivos destino) y lo construyen los agentes
  de apps.
- **Blindaje (experimental, sin claim «enterprise»)**: particiones BOOT + SYSTEM
  cifradas LUKS2 con una sola clave, wizard TTY en el primer boot,
  prompt de contraseña antes del menú en Secure Mode, y endurecimiento
  de línea de comandos del kernel en las entradas Secure/Setup:
  `lockdown=integrity iommu=force init_on_free=1 slab_nomerge pti=on
  vsyscall=none debugfs=off` (además de los parámetros que Tails ya
  trae: `mds=full,nosmt`, `spec_store_bypass_disable=on`, etc.).

## Inventario de apps (carpeta Marock en GNOME)

| App | Qué hace |
|---|---|
| Marock Control Center | Dashboard: modo, Tor, cámara/mic, Anti-Chupón |
| Marock Firewall y Anti-Chupón | Modos normal/secure/lockdown + contadores |
| Marock Red por App | Tor o sin red por aplicación |
| Marock Cámara y Micrófono | Kill de cámara/mic/GPS/Bluetooth + matar Wi-Fi/Ethernet |
| Marock Cifrado | Estado LUKS, contraseña de boot, recuperación |
| Espacio Persistente (Marock) | Persistencia LUKS2 (sustituye la app stock de Tails) |
| Marock Duress PIN | PIN de emergencia (apagado; borrado opcional) |
| Marock Tor — Mapa de Relays | Globo 3D, relays manual/aleatorio, rotación, anti-ISP |
| Marock Perfiles | Perfiles Normal/Blindado/Lockdown/Anti-ISP + personalizados |
| Marock Anti-Stingray | Evil-twin/rogue DHCP-DNS/ARP, pin BSSID, matar WWAN |
| Marock Killswitch | Opcional: corta red si Tor cae + log cifrado entre apagados |

Bluetooth arranca **apagado** por defecto (rfkill + servicio enmascarado
+ blacklist de drivers; el interruptor de la app lo revive en sesión).
Hoja de prueba en hardware: `docs/prueba-apps-0.3.0.md`.

## Cómo llegan las apps a la sesión

1. Al compilar, `apps/rootfs/` se incrusta en el **initrd** de la imagen
   instaladora y de la ISO como `/marock-rootfs`, junto al hook
   `scripts/init-bottom/0060-marock-apps`.
2. Al arrancar, cuando el rootfs vivo ya está montado y antes de
   `switch_root`, el hook copia el árbol a la sesión (preservando
   permisos y enlaces simbólicos, incluidos los `*.wants` de systemd),
   compila las bases dconf (`dconf update`, para que el wallpaper ML y
   los ajustes GNOME apliquen desde el primer login) y refresca la
   caché de librerías solo si las apps traen `.so`.
3. El rootfs vivo es un overlay tmpfs sobre el squashfs de solo
   lectura: la copia es **amnésica**, existe solo en esa sesión y nunca
   escribe en el USB.
4. El hook es **fail-soft**: si algo falla, lo registra y el arranque
   continúa. Un árbol de apps roto jamás impide arrancar.

## Normal Mode con particiones cifradas (requisito de Mario)

Aunque el USB ya tenga BOOT + SYSTEM cifrados, **Normal Mode sigue
siendo usable sin los datos encriptados**:

- La entrada por defecto sigue siendo **Marock Normal** (timeout 10 s),
  con los parámetros de kernel de Tails intactos (solo se añade el
  marcador `marock.mode=normal`), para no cambiar su comportamiento ni
  su huella de red.
- El hook de apps corre igual en Normal y en Secure, pero **nunca monta,
  desbloquea ni sondea particiones LUKS**. En Normal Mode las
  particiones cifradas quedan selladas y la sesión simplemente no tiene
  acceso a esos datos; las apps Marock sí están disponibles.
- Secure Mode pide la contraseña en TTY (GRUB cryptodisk sobre BOOT
  cifrado) antes del menú; la clave aleatoria dentro de BOOT desbloquea
  SYSTEM en el initramfs, nunca por la línea de comandos del kernel.

## Límites honestos (no teatro de seguridad)

- **Secure Boot no se afirma**: falta enrolar la clave MOK de Marock
  (`boot/uefi/README.md`). Sin MOK, la ESP/stage-0 no está autenticada
  (riesgo evil-maid R-01).
- **dm-verity + manifiesto firmado aún no se imponen** en la ruta
  Secure; el cifrado no es autenticación.
- **El Duress PIN es a nivel app**, no un slot LUKS de coacción: no
  borra claves ni simula un sistema señuelo a nivel disco.
- **Red por app = Tor o sin red** (fail-closed sobre el enforcement de
  Tor de Tails); no hay salida directa «clearnet» por app, y
  Anti-Chupón es contabilidad/alertas anti-drenaje transparente, jamás
  evasión de facturación de la operadora.
- En la **ISO**, las entradas Secure/Setup siguen siendo marcadores: el
  wizard y el desbloqueo Secure viven solo en la imagen instaladora
  (una ISO no puede cifrarse con LUKS y seguir arrancando). Las apps sí
  van en la ISO y se instalan en la sesión igual que en el `.img`.
- La línea de kernel real de Secure Mode la genera el wizard dentro de
  BOOT cifrado y ya trae el set completo (`lockdown=integrity
  iommu=force init_on_free=1 slab_nomerge pti=on vsyscall=none
  debugfs=off`); la entrada Secure de la ESP también lo exporta como
  variable GRUB `marock_hardening`.
- Compromiso de firmware/hardware y coacción física están fuera del
  alcance del blindaje por software.
