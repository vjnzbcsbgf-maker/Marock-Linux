# Marock — Memoria y amnesia

Política de memoria de Marock Linux: la sesión vive en RAM, no deja
copias en disco y al apagar se sobrescribe lo que se puede sobrescribir.
Este documento dice qué hace cada capa y, con la misma claridad, qué
**no** puede prometer.

## Capas implementadas

| Superficie | Mecanismo | Dónde |
|---|---|---|
| Swap en disco | `swapoff -a` al arrancar + `swap.target` enmascarado (runtime, solo sesión) + `vm.swappiness=0` | `marock-amnesia.service`, `99-marock-amnesia.conf` (sysctl) |
| zram (swap comprimido en RAM) | módulo bloqueado (`blacklist` + `install zram /bin/false`), `systemd-zram-setup@.service` enmascarado, `zram-generator.conf` vacío (sin sección `[zram0]` no se crea dispositivo) | `etc/modprobe.d/marock-amnesia.conf`, `etc/systemd/zram-generator.conf` |
| Hibernación | `hibernate.target`, `hybrid-sleep.target` y `suspend-then-hibernate.target` enmascarados; `/sys/power/disk` restringido a `shutdown`; tecla de hibernación ignorada | `marock-amnesia.service`, `logind.conf.d/99-marock-amnesia.conf` |
| Suspensión (suspend-to-RAM) | `suspend.target` enmascarado; cerrar la tapa **bloquea la pantalla**, no suspende; tecla de suspensión ignorada | idem |
| Core dumps | `kernel.core_pattern=\|/bin/false`, `fs.suid_dumpable=0`, `DefaultLimitCORE=0` (sistema y usuario), `limits.d` core 0 (incluye root), `coredump.conf.d` `Storage=none` + `ProcessSizeMax=0`, `systemd-coredump` enmascarado, `vm.oom_dump_tasks=0` | sysctl + `etc/systemd/*.conf.d/` + `etc/security/limits.d/` |
| Journal | `Storage=volatile` (RAM), tope `RuntimeMaxUse=64M`, sin reenvío a syslog persistente | `journald.conf.d/99-marock-amnesia.conf` |
| `/tmp` y `/var/tmp` | tmpfs explícito `mode=1777,strictatime,nosuid,nodev,noexec`, topes 50 % / 25 % de RAM; enlaces `local-fs.target.wants` creados por el hook init-bottom (el snapshot no transporta symlinks) | `etc/systemd/system/tmp.mount`, `var-tmp.mount`, `0060-marock-apps` |
| Overlay de sesión | tmpfs sobre squashfs de solo lectura (upstream Tails): todo lo escrito en sesión muere al apagar | diseño base |
| RAM wipe al apagar | `ExecStop` de `marock-amnesia.service`: `drop_caches=3` y luego asigna+touches páginas a cero sobre casi toda la RAM libre (reserva 512 MiB, tope 32 GiB, presupuesto 15 s, mappings retenidos para no reusar las mismas páginas) | `/usr/local/sbin/marock-amnesia wipe` |
| Páginas del kernel liberadas | `init_on_free=1` en la cmdline (upstream + entradas Secure/Setup) | entradas GRUB / wizard |

Si tras `swapoff -a` quedara swap activo (p. ej. un dispositivo que no
se puede desactivar), la unidad **falla visiblemente** en vez de
fingir amnesia; el arranque continúa, pero el estado queda registrado
en el journal de la sesión y `marock-amnesia status` lo muestra.

## Decisiones con coste (deliberadas)

- **Sin suspensión**: suspender mantiene claves LUKS y memoria de
  sesión alimentadas y expuestas a DMA/cold-boot con la tapa cerrada.
  Cerrar la tapa bloquea; la protección real es apagar del todo.
  Quien necesite suspender en una sesión concreta puede desenmascarar
  `suspend.target` como admin; muere con la sesión.
- **`/tmp` con `noexec`**: instaladores que extraen y ejecutan desde
  `/tmp` fallan. En Secure Mode no hay instalaciones en runtime; el
  escape de sesión es `mount -o remount,exec /tmp` como admin.
- **Apagado unos segundos más lento**: el wipe toca la RAM libre
  (presupuesto 15 s, normalmente mucho menos).
- **Sin swap**: con poca RAM y muchas pestañas, el OOM killer puede
  cerrar procesos en vez de paginar. Es el precio de que ninguna
  página de sesión toque el disco interno (en la Lenovo objetivo hay
  un Kali instalado cuyo swap jamás debe recibir páginas de Marock).

## Límites honestos

- El wipe en userspace sobrescribe **páginas libres**. No borra memoria
  del kernel aún residente (claves LUKS, tablas de páginas), ni la de
  procesos que sigan vivos en ese instante, ni VRAM de la GPU, ni
  registros/firmware. `init_on_free=1` cubre objetos del kernel
  liberados; no es una prueba de RAM limpia.
- **Cold-boot**: tras apagar, la RAM decae en segundos-minutos según
  temperatura y módulo. El wipe reduce la ventana; no la elimina.
  Pantalla bloqueada con volúmenes LUKS abiertos sigue expuesta a
  ataque físico/DMA: solo el apagado completo + tiempo de decaimiento
  reduce esa exposición. Firmware/hardware comprometido y coerción
  quedan fuera de alcance (baseline).
- La persistencia cifrada es la excepción intencional: lo que el
  usuario guarda ahí sobrevive por diseño, con su propia contraseña.
- El mecanismo exacto de borrado de RAM de upstream Tails no se ha
  verificado en este árbol; Marock no reclama heredarlo: reclama solo
  las capas de la tabla, probadas estáticamente
  (`tests/apps/test_amnesia.py`) y pendientes de evidencia física.
- `zswap` (compresión dentro del propio swap) no aplica sin swap,
  pero si el kernel lo trae integrado conviene fijarlo apagado por
  cmdline (abajo).

## Pendiente del integrador (cmdline, no tocado aquí)

Las entradas GRUB/wizard ya llevan `init_on_free=1`. A evaluar en la
Lenovo antes de vender, con medición de arranque/rendimiento:

- `nohibernate` — segunda cerradura a nivel kernel.
- `zswap.enabled=0` — explícito aunque no haya swap.
- `init_on_alloc=1` — cero al asignar además de al liberar; coste de
  rendimiento real, medir antes de fijarlo.
- Confirmar que ninguna entrada genera `resume=UUID=...` (hoy no
  aparece `resume=` en `apps/`, `build/` ni `boot/`; verificado por
  grep el 2026-12-17) y que live-boot no activa swap del disco interno
  antes de que corra `marock-amnesia.service`.

## Verificación en la Lenovo (pendiente, evidencia requerida)

1. `cat /proc/swaps` → solo cabecera. `marock-amnesia status`.
2. `systemctl status marock-amnesia` → activo, sin error de swap.
3. Menú de energía sin suspender/hibernar; cerrar tapa → bloqueo.
4. `ulimit -c` → 0; provocar un crash de prueba → sin core en disco
   ni en `coredumpctl`.
5. `findmnt /tmp /var/tmp` → tmpfs con `nosuid,nodev,noexec`.
6. `journalctl --disk-usage` → volátil, bajo el tope.
7. Apagar y cronometrar; journal de la sesión siguiente sin rastros
   de la anterior (sin persistencia desbloqueada).
8. Retirada de emergencia del USB: apagado inmediato upstream sigue
   funcionando en Normal y Secure.
