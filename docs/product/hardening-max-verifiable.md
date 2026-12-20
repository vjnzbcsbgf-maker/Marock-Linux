# Marock Linux — Endurecimiento máximo verificable

> **Estado: 0.3.0-experimental. Sin auditoría externa. Auditoría interna
> final: NO-GO para claims de release** (`../../audits/final-audit.md`,
> registro vivo en [`grietas.md`](grietas.md)).
>
> Este documento define el techo de endurecimiento al que Marock puede
> aspirar **sin mentir**: cada control cuenta solo cuando se puede señalar
> la amenaza que reduce, el mecanismo que lo impone, la prueba negativa que
> lo ejercita y el límite que sigue abierto. No afirma que Marock sea
> «inquebrantable», «10/10», «stable» ni «más anónimo que Tails»: esas
> frases están prohibidas hasta que los gates citados cierren con
> evidencia, y algunas están prohibidas siempre (ver §9).

Compañeros: [`../../THREAT_MODEL.md`](../../THREAT_MODEL.md) (R-01…R-20),
[`../../SECURITY.md`](../../SECURITY.md), [`grietas.md`](grietas.md)
(G-xx, fuente canónica de lo abierto), [`kernel-hardening.md`](kernel-hardening.md),
[`dm-verity.md`](dm-verity.md), [`evil-maid.md`](evil-maid.md),
[`firewall.md`](firewall.md), [`../../security/lsm.md`](../../security/lsm.md),
[`../../security/seccomp-namespaces.md`](../../security/seccomp-namespaces.md).

---

## 1. Qué significa «máximo verificable»

«Máximo» no es «todo lo que se nos ocurra activar». Es la **frontera de
Pareto** entre cuatro fuerzas que se pisan entre sí:

1. **Seguridad** — menos superficie, menos privilegio, fail-closed.
2. **Anonimato** — parecerse a Tails stock; cada divergencia visible en el
   cable o en el fingerprint puede encoger el conjunto de anonimato (G-10).
3. **Usabilidad en la máquina objetivo** — Lenovo IdeaPad L340-15API
   (Ryzen 7 3700U / Vega 10); un control que rompe Wi-Fi, GPU o Tor
   Bootstrap empuja al usuario a desactivar el blindaje entero.
4. **Mantenibilidad upstream** — kernel firmado de Tails/Debian y su
   cadencia de CVE valen más que un fork propio sin firmar ni auditar.

Un control está en la frontera cuando endurecer más obligaría a sacrificar
otra fuerza de forma desproporcionada, **y eso queda escrito**. Ejemplo:
no se desactivan los user namespaces sin privilegios aunque suenen
peligrosos, porque el sandbox de Tor Browser (Flatpak/bubblewrap) depende
de ellos; desactivarlos debilitaría el navegador para «endurecer» un
titular. Eso no es máximo: es teatro con coste real.

### 1.1 La ficha obligatoria de cada control

Ningún control suma si no puede rellenar esta ficha completa:

| Campo | Pregunta que responde |
|---|---|
| Amenaza | ¿Qué atacante, con qué acceso, haciendo qué? (R-xx / G-xx) |
| Mecanismo impuesto | ¿Qué código/config lo impone en runtime, en qué modo (Normal/Secure/Setup)? |
| Superficie que cierra | ¿Qué deja de ser posible, exactamente? |
| Prueba negativa | ¿Qué intento debe **fallar** si el control funciona? |
| Evidencia | ¿Dónde está la salida fechada de esa prueba, sobre qué imagen/commit y qué hardware? |
| Coste | ¿Qué rompe o ralentiza, y quién lo paga? |
| Límite residual | ¿Qué sigue pudiendo hacer el atacante a pesar del control? |

Si falta un campo, el control es una intención, no una protección. Las
intenciones se documentan como diseño; no se venden, no se cuentan en
ningún marcador y no aparecen en copy de producto como hechos.

### 1.2 Escala de evidencia

Toda afirmación de este repo debería poder etiquetarse con un nivel. El
nivel manda sobre el adjetivo: no se puede decir «verificado» con E2 ni
«probado en hardware» con E3.

| Nivel | Qué es | Claim máximo permitido |
|---|---|---|
| **E0** | Idea, diseño, política escrita (`security-policy.json`, roadmap) | «Diseñado / previsto» |
| **E1** | Código/config en el árbol, leído por un revisor | «Implementado en código, sin probar» |
| **E2** | Tests unitarios/estructurales, a menudo con stubs | «Unit-testeado» (nombrando el stub) |
| **E3** | Mecanismo real ejercitado local/QEMU: binario real, bus real, `nft` real, tamper real | «Probado en QEMU/local» |
| **E4** | Hardware objetivo (Lenovo), imagen identificada por hash, con negativos | «Probado en la Lenovo objetivo» |
| **E5** | Revisión independiente/externa + tiempo en uso + respuesta a hallazgos | «Auditado» (solo del alcance auditado) |

Reglas de la escala:

- **Un stub que asume la propiedad que prueba no sube de E2.** Caso real:
  el test de G-31 devolvía un UUID largo para una FAT32 que en la vida real
  reporta un serial corto (`4D41-524C`); la suite estaba verde y Secure
  moría en el layout real. Verde unitario ≠ hardware.
- **Declarado ≠ cargado.** Una unit de systemd con `SystemCallFilter=`, un
  perfil AppArmor en disco o una regla nft en un archivo son E1 hasta que
  algo demuestra que el kernel los aceptó y los aplica en la sesión real.
- **La evidencia caduca.** Vale para la imagen/commit y el hardware
  nombrados. «En el árbol / Unreleased» no es «en la imagen que
  descargaste»; cada paquete de evidencia (§7) fija hash de imagen,
  commit, modo y fecha.
- **Un P0 abierto tapa el marcador entero.** No se promedia un evil-maid
  abierto (G-01) con veinte sysctls correctos para sacar una nota alta.

---

## 2. Evidencia vs teatro: el catálogo

Teatro es todo lo que *parece* blindaje en una captura, un JSON o un
titular, pero no cambia lo que un atacante puede hacer. Casos reales de
este árbol, para reconocer el patrón:

| Teatro | Por qué no protege | Lo que sí contaría |
|---|---|---|
| `grub.cfg` que calcula el SHA-256 de la ESP y se «autoverifica» | Quien edita la ESP edita también el verificador y el hash esperado ([`evil-maid.md`](evil-maid.md)) | Cadena firmada verificada por firmware (Secure Boot + MOK + UKI firmado) |
| Clamar `hidepid` porque aparece en `build/installer/security-policy.json` | Nada lo aplica: no hay remount de `/proc` con `hidepid` (el propio sysctl lo admite; G-24) | Unidad que lo monte + regresión GNOME/polkit en Lenovo, o borrar el claim |
| Clamar «Landlock para daemons Marock» | No hay código Landlock; la unit de agentd dice «Landlock-style» y systemd no tiene directiva Landlock | Código que llame a la API Landlock + test que intente salir del árbol permitido |
| Perfil AppArmor en `kernel/lsm/apparmor.d/` para binarios que no existen como ejecutables | No se adjunta a nada; confina cero procesos ([`../../security/lsm.md`](../../security/lsm.md) §4) | Perfil nombrado adjunto por la unit (`AppArmorProfile=`) + denegaciones observadas en enforce |
| Contadores Anti-Chupón presentados como «firewall» | Contar no es denegar; la tabla de contadores tiene política accept | Tabla default-deny cargada + captura de paquetes que muestre drops |
| Killswitch en la GUI presentado como garantía de arranque | La tabla no se carga al boot; solo al armar/pánico ([`firewall.md`](firewall.md)) | Decirlo como lo que es: herramienta de sesión, no propiedad del arranque |
| Interruptor de cámara/mic en GUI sin estado por defecto probado | Si el módulo carga al enumerar el hardware, la ventana de exposición ya existió; además los docs se contradicen sobre el default (G-09) | Estado por defecto medido en la imagen + `lsmod`/nodos de dispositivo archivados |
| `systemd-analyze security` con buena nota | Es una heurística de checklist; ignora auto-sandboxing y enforcement real | Intentos reales de escape por unit (escribir fuera, syscall denegada, red denegada) |
| SHA-256 junto a la descarga presentado como «descarga verificada» | Quien sustituye la descarga sustituye el hash; sin clave offline (G-03) solo detecta corrupción | Firma con clave offline cuya huella se obtiene por canal independiente |
| dm-verity presentado como «arranque autenticado» | Protege el squashfs *después* de desbloquear; la ESP que pide la contraseña sigue sin autenticar (G-01) y la clave es por instalación | Cadena ESP→UKI firmada + verity con clave de release + anti-rollback autenticado |
| «Kernel endurecido/exclusivo Marock» | El kernel es el firmado de Tails; el delta es cmdline+sysctl+modprobe ([`kernel-hardening.md`](kernel-hardening.md)) | Decir exactamente ese delta, con su evidencia |
| Antivirus por firmas, «anti-rootkit», escáner milagro | Firmas no detectan lo desconocido y dan falsa calma; el diseño es inmutabilidad+confinamiento+egress-deny+amnesia | Mantener la negativa explícita: no hay garantía anti-malware |
| Número de agentes, líneas o sysctls como métrica de seguridad | Volumen no es cobertura; puede ser superficie nueva | Cobertura por amenaza con prueba negativa (§1.1) |

Regla práctica: **si quitar el control no cambia ningún test negativo, el
control era decoración.** Todo control nuevo debe llegar con el test que
se pone rojo sin él.

---

## 3. Inventario honesto por capas

Estado resumido del árbol; el detalle y las fechas viven en los docs
citados y en [`grietas.md`](grietas.md). «Árbol» ≠ imagen
0.3.0-experimental publicada: lo marcado Unreleased no está en esa imagen
hasta construir y probar otra.

### 3.1 Arranque y cadena de confianza

- **Normal Mode:** cmdline upstream de Tails + overlay de apps (sysctl,
  modprobe, USBGuard, firewall cuentan/deniegan según modo). No es
  byte-idéntico a Tails stock en runtime y no debe decirse que lo es.
- **Secure Mode (árbol):** BOOT y SYSTEM LUKS2; contraseña única en TTY
  antes del menú; keyfile aleatorio dentro de BOOT cifrado desbloquea
  SYSTEM (nunca en la cmdline); dm-verity + manifiesto v2 firmado Ed25519
  verificados fail-closed antes de exponer el squashfs; sin fallback a
  Normal/MAROCKLIVE; sin shell de rescate.
- **Lo que falta para llamarlo autenticado:** la ESP va en claro y sin
  autenticar (G-01/R-01): `grub.cfg`/cmdline/initrd son editables por un
  evil-maid y el prompt que pide la contraseña vive ahí. Enrolar una MOK
  no autentica nada por sí solo (`protected=false` hasta que exista cadena
  firmada por esa MOK y probada en la máquina). La clave verity es **por
  instalación** y vive dentro de BOOT: detecta a quien escribe SYSTEM sin
  la contraseña, no prueba origen oficial, y quien tenga la contraseña
  puede extraerla y re-firmar. Anti-rollback autenticado: pendiente
  (hoy solo `SECURITY_VERSION ≥ 1`). Clave offline de release: no existe
  (G-03); las descargas van sin firmar.

### 3.2 Cifrado en reposo

- LUKS2 BOOT (slot PBKDF2 para GRUB —GRUB no hace Argon2id— con
  iteraciones altas + slot Argon2id) y SYSTEM (Argon2id vía keyfile);
  persistencia opcional con frase separada, apagada por defecto.
- Una sola clave abre BOOT+SYSTEM por diseño del fundador: quien la sepa y
  tenga el USB, arranca. La persistencia conserva su propia frase.
- Cifrado ≠ autenticación: AES-XTS da confidencialidad; la integridad es
  trabajo de dm-verity/manifiesto, con los límites de §3.1.
- Remanencia en USB reutilizada (G-32): el árbol sobrescribe cada
  partición entera antes de `luksFormat`, pero es sobrescritura lógica —
  el wear-leveling flash puede retener celdas inalcanzables y el espacio
  sin asignar no se toca. No prometer borrado físico ni denegación
  plausible: no se reclama ninguna de las dos.
- TPM2: diseñado, **no implementado** en el wizard. Cuando exista, será
  factor adicional con recovery obligatoria, nunca única llave ni magia:
  un TPM sella contra PCRs, no contra coerción ni firmware comprometido.

### 3.3 Kernel: cmdline, sysctl, módulos

Delta real sobre el kernel firmado de Tails (detalle y matriz en
[`kernel-hardening.md`](kernel-hardening.md)):

- Secure/Setup: `lockdown=integrity iommu=force init_on_free=1
  slab_nomerge pti=on vsyscall=none debugfs=off` sobre el set upstream
  (`slab_nomerge slub_debug=FZ vsyscall=none init_on_free=1 mds=full,nosmt
  page_alloc.shuffle=1 randomize_kstack_offset=on
  spec_store_bypass_disable=on`, entre otros). Normal conserva los
  parámetros upstream.
- `lockdown=integrity` es **afirmado por cmdline**, no por firmware,
  mientras no haya MOK+cadena firmada: protege contra root en sesión
  (módulos sin firmar, `/dev/mem`, kexec sin firmar, hibernación), no
  contra quien edita la ESP antes de arrancar. `lockdown=confidentiality`
  sigue experimental hasta validarlo en la Lenovo.
- sysctl en ambos modos (`99-marock-hardening.conf`): `kptr_restrict=2`,
  `dmesg_restrict=1`, `perf_event_paranoid=3`,
  `unprivileged_bpf_disabled=2`, `bpf_jit_harden=2`, `sysrq=0`,
  `kexec_load_disabled=1`, `unprivileged_userfaultfd=0`,
  `ldisc_autoload=0`, `randomize_va_space=2`, `core_pattern=|/bin/false`,
  `ptrace_scope=2`, `protected_*`, `mmap_min_addr=65536`,
  `swappiness=0`, anti-spoof de red (`rp_filter=1` estricto — vigilar
  captive portals—, redirects/source-route off, syncookies, `tcp_rfc1337`).
- **No aplicado, no clamar:** `hidepid`, IMA appraisal,
  `module.sig_enforce=1` (lockdown cubre el caso práctico; sig_enforce a
  ciegas puede brickear el arranque si un módulo necesario viniera sin
  firmar), kernel propio/compilado por Marock (el fragmento de
  `kernel/config/` es política para una futura ruta source, E0/E1, no el
  kernel que arranca).
- Modprobe: WWAN/celular y FireWire/`thunderbolt-net` con blacklist +
  `install /bin/false` (duro); `zram` igual (amnesia); Bluetooth solo
  blacklist (el toggle lo revive explícitamente); cámara/USB-audio con
  blacklist estática y kill duro en runtime vía toggle — el estado por
  defecto exacto debe medirse en imagen, porque los docs se contradicen
  (G-09). El núcleo `thunderbolt` queda cargable a propósito (docks/
  pantallas); la defensa DMA es IOMMU + USBGuard, no quitar el módulo.
- Consistencia frágil conocida: el set de hardening vive en cinco sitios
  (tres constantes `HARDENING_PARAMS` + líneas inline de wizard/provision)
  sin test CI que los fije iguales. Hasta que ese test exista, «el set es
  idéntico en todas las entradas» es E1, no un hecho.

### 3.4 Confinamiento: AppArmor, seccomp, systemd

- AppArmor es el MAC primario (heredado de Tails/Debian). Tor Browser va
  además en Flatpak/bubblewrap: **no tocar** su perfil a ciegas. Hueco
  heredado y documentado upstream: en la base 7.x AppArmor no media
  D-Bus/sockets Unix como haría la ABI 5.0; hay escapes vía D-Bus/dconf en
  varias apps. Marock lo hereda en ambos modos y no debe ocultarlo.
- Delta Marock real: **un** perfil nombrado en enforce para
  `marock-agentd`, adjunto por `AppArmorProfile=`, validado con
  `apparmor_parser` (E2: parsea; comportamiento en enforce en Lenovo sin
  probar). Es un daemon root con allowlist amplia (`net_admin`,
  `sys_admin`, `sys_module`, `dac_override`, `/dev/sd*` rw): estrecha, no
  neutraliza. Las demás units Marock (amnesia, firewall, guards, etc.)
  **no tienen perfil AppArmor**: su confinamiento es seccomp +
  capabilities, y seccomp no media rutas.
- Las units Marock declaran filtro seccomp (`@system-service` +
  denegar `io_uring_*`/`bpf`/`ptrace`/`perf_event_open`/`userfaultfd`),
  `RestrictNamespaces=yes` e `IPAddressDeny=any`; la mayoría con
  `NoNewPrivileges=yes`, `ProtectSystem=strict`, `UMask=0077`; agentd es
  la excepción documentada en las tres. Corren como root (sin
  `User=`/`DynamicUser=`): ninguna es «Tier A» y no debe describirse el
  conjunto como confinado de verdad. Los guards de killswitch/stingray
  retienen `CAP_SETUID`/`CAP_SETGID` sin MAC detrás: compromiso ahí ≈
  root. Declarado en unit = E1 hasta medirlo en sesión (§7).
- SELinux/SMACK/Tomoyo: rechazados con motivo (excluyentes con AppArmor;
  política completa desde cero rompería el aislamiento probado de Tails).
  BPF LSM e IPE: no en v1. `lsm=` personalizado: prohibido salvo UKI
  firmado que reproduzca la lista upstream exacta — un typo borra
  AppArmor en silencio.

### 3.5 Red y Tor

- El enforcement Tor es de Tails (solo `debian-tor` sale) y sigue siendo
  imprescindible; Marock añade una tabla nftables delante
  (`inet marock_firewall`, prioridad −5): en `secure`/`lockdown` deniega
  LAN/multicast/reservadas, DNS en claro/DoT/DoQ/mDNS/LLMNR e IPv6,
  también para el propio `debian-tor`; `normal` cuenta y deja pasar LAN.
  Anti-Chupón cuenta (nunca acepta ni redirige; no es bypass de Tor ni
  circunvención de facturación de operadora). Killswitch opcional de
  sesión, no de arranque.
- Límites: ordenación `Before=NetworkManager` no es puerta de dependencia
  — si una unit Marock falla, NetworkManager arranca igual y solo queda
  el firewall de Tails; «sin ventana de egress sin filtrar» exige
  inyección de fallo probada. Canal DHCP en Secure (G-08) y DoH dentro de
  apps (G-11) son superficies reales. Evidencia hoy: tests estructurales
  (E2); falta validación `nft` real + captura de paquetes en Lenovo (E4).
- Anonimato: esta capa **no** hace a nadie más anónimo que Tails. Pins de
  relay/país, rotaciones agresivas o directivas torrc divergentes encogen
  el conjunto de anonimato (G-10); la regla del snippet es «solo valores
  iguales al default o sin efecto en el cable», resto opt-in con aviso.

### 3.6 Hardware, USB, radios

- USBGuard activo en el overlay con delta mínimo sobre upstream:
  `InsertedDevicePolicy=block` (insertado tras el arranque = bloqueado,
  GNOME ya no auto-permite en sesión desbloqueada), IPC solo root,
  `HidePII=true`. Límite heredado: lo presente al arrancar el daemon se
  permite (`PresentDevicePolicy=allow`, G-13) — el USB de arranque y lo
  interno deben funcionar; un BadUSB presente desde el boot es otro
  problema y se dice así.
- DMA: `iommu=force` (AMD IOMMU, Picasso) en Secure/Setup + blacklists de
  §3.3. Riesgo conocido: Vega 10 + traducción IOMMU puede degradar
  pantalla/rendimiento según BIOS; falta soak en Lenovo. Si hiciera falta
  `iommu=pt`, es un downgrade documentado y firmado, nunca un ajuste
  silencioso. Tampoco `iommu=soft` de tapadillo.
- Radios/sensores: Bluetooth apagado al arrancar; cámara/mic/GPS con
  controles de sistema (mic interno silenciado en captura, no módulo
  descargado — comparte `snd_hda_intel` con altavoces). Default exacto de
  cámara/mic: a medir, no a afirmar (G-09). Sin kill switches físicos en
  la Lenovo objetivo: el control es software y se nombra como tal.

### 3.7 Memoria y amnesia

- Sin swap (swapoff + `swap.target` enmascarado + `swappiness=0`), sin
  zram, sin hibernación ni suspensión (tapa = bloqueo de pantalla), core
  dumps a `/bin/false` por varias capas, journal volátil con tope,
  `/tmp` y `/var/tmp` tmpfs `nosuid,nodev,noexec`, overlay tmpfs sobre
  squashfs de solo lectura, wipe de RAM libre al apagar con presupuesto
  de tiempo, `init_on_free=1`.
- Límites: el wipe toca RAM *libre*; no garantiza secretos en RAM sin
  wipe garantizado (G-14: keyfile y claves viven en memoria mientras la
  sesión vive), ni contra cold-boot con la máquina encendida/desbloqueada,
  ni contra firmware/hardware comprometido. Amnesia reduce lo que queda
  tras apagar; no borra lo que un atacante con la sesión abierta ya vio.

### 3.8 Sesión, agentd e identidades

- agentd es la superficie privilegiada central: acciones
  destructivas/desprotectoras exigen código de presencia de un solo uso
  (90 s, atado a acción+parámetros+uid+pid) entregado solo en GUI Marock
  verificada o tty de consola, **nunca** por notificación del bus de
  sesión — cualquier proceso del mismo uid puede hacerse monitor
  (`BecomeMonitor`/eavesdrop) y capturar el código (G-04, reabierta).
  Pendiente: test con bus real intentando el ataque, actualizar el test
  que aún espera el canal viejo y evidencia en GNOME real. Si ningún
  canal seguro entrega, la acción falla cerrada; jamás se vuelve a la
  notificación con código.
- Identidades: vault cifrada por identidad, home aislado y perfil Tor
  Browser separado; persisten solo con persistencia cifrada desbloqueada,
  si no viven en RAM. Límite literal: **no** son usuarios del SO separados
  — comparten uid `amnesia`, kernel, daemon Tor y namespace de red. La
  separación es de archivos/vault/perfil, y así se describe, sin
  compararla con perfiles de GrapheneOS como si fuera lo mismo.
- Init-bottom fail-closed en Secure: si la capa de apps/blindaje no se
  instala completa, Secure apaga; Normal arranca con marcador
  `ARMOR-DEGRADED` inconfundible. Un blindaje degradado en silencio sería
  peor que no arrancar: el usuario debe saber en qué estado está.

### 3.9 Build, suministro y actualizaciones

- Transformación determinista de una ISO Tails 7.19.1 fijada y verificada
  (SHA-256 + OpenPGP upstream), remaster en contenedor Debian fijado.
  Determinismo same-host probado; identidad bit a bit cross-host **no**
  probada. No es build reproducible desde fuente.
- Sin clave offline de release (G-03): checksums sin firmar, tooling de
  firma fail-closed sin clave, updates sin autenticación de origen. La
  ceremonia está documentada; la clave no existe. Hasta que exista,
  «actualización firmada» y «descarga verificada» son E0.
- Un stick provisionado es intencionalmente no reproducible (salts LUKS,
  keyfile, clave verity por instalación nacen en el dispositivo). Si dos
  sticks coincidieran, sería un bug crítico de entropía, no una virtud.

---

## 4. Matriz control → prueba negativa → estado

La tabla que manda. «Estado» usa la escala de §1.2 y apunta al gate que
lo cierra. Si una fila no puede completarse, el control no suma.

| Control | Prueba negativa que debe fallar | Estado hoy | Gate |
|---|---|---|---|
| ESP autenticada (Secure Boot+MOK+UKI) | Editar `grub.cfg`/cmdline/initrd ⇒ firmware rechaza o no se pide contraseña a un prompt falso | E1 (flujo guiado, claves desechables; `protected=false`) | G-01 |
| dm-verity+manifiesto en Secure | Corromper 1 bloque de SYSTEM/árbol o firma ⇒ poweroff, sin fallback | E2 (unit+mocks+OpenSSL real; sin Lenovo) | G-02, G-06 |
| Anti-rollback autenticado | Reproducir SYSTEM antiguo firmado válido ⇒ rechazo | E0/E1 (`SECURITY_VERSION ≥ 1` no basta) | G-02 |
| Firma de release/updates | Sustituir imagen+hashes en el espejo ⇒ verificación de origen falla | E0 (sin clave; tooling fail-closed) | G-03 |
| Presencia agentd | Proceso uid 1000 con `BecomeMonitor` intenta capturar/usar el código ⇒ no lo obtiene | E1/E2 (canal cambiado; sin bus real ni GNOME) | G-04 |
| Blindaje completo o nada (Secure) | Romper la instalación de apps ⇒ Secure apaga, no arranca degradado | E1/E2 | G-05, G-06 |
| Lockdown integrity | Como root en sesión: cargar módulo sin firmar, kexec, `/dev/mem` ⇒ denegado; `[integrity]` en `/sys/kernel/security/lockdown` | E1 (cmdline; sin lectura archivada en Lenovo) | G-06 |
| IOMMU force | Grupos IOMMU poblados; DMA de dispositivo no autorizado sin acceso a RAM de sesión; Vega/Wi-Fi estables en soak ≥4 h | E1 | G-06 |
| Sysctl set | Leer valores en sesión y comparar con el archivo; intentos (`dmesg` sin privilegio, ptrace a proceso ajeno) denegados | E1/E2 | G-06 |
| Modprobe duro (WWAN/FireWire/zram) | `modprobe` explícito como root ⇒ `/bin/false`; módulo ausente en `lsmod` | E1/E2 | G-06 |
| AppArmor agentd enforce | Acción fuera de la allowlist ⇒ denegada y registrada; sin denegaciones espurias en uso normal | E2 (parser) | G-06 |
| Seccomp/caps por unit | Syscall denegada (`bpf`, `ptrace`…) ⇒ EPERM; capability fuera del bounding set ⇒ denegada | E1 (declarado) | G-06 |
| Firewall secure/lockdown | Desde la LAN y desde la sesión: DNS en claro, IPv6, LAN, DoT ⇒ drop+contador; solo Tor sale; captura host-side | E2 (estructural) | G-06, G-08, G-11 |
| Fallo de unit de red | Matar/romper unit Marock antes de NetworkManager ⇒ no hay egress sin filtrar o el estado degradado es inconfundible | E0/E1 | G-06 |
| USBGuard | BadUSB/HID insertado con sesión desbloqueada ⇒ bloqueado; sesión no puede auto-permitir vía IPC | E1/E2 (config activa; sin físico) | G-06, G-13 |
| Amnesia | Tras apagar: sin swap usado, sin journal en disco, `/tmp` noexec, sesión no persiste sin persistencia | E1/E2 | G-06, G-14 |
| Identidades | Identidad A no lee vault/home de B sin su clave; sin persistencia, nada sobrevive al apagado | E1/E2 | G-06 |
| Wizard/BORRAR/recuperación | Provisionar a medias, reiniciar, `BORRAR`, completar; negativos (marker, identidad cambiada, respuesta ≠BORRAR) no borran | E2 (stubs conductuales) | G-31, G-33 |
| Wipe de particiones | Patrón sembrado en el interior no aparece en crudo tras provisionar (QEMU y Kingston real, con tiempos) | E2 (unit interior) | G-32 |
| Reproducibilidad | Dos hosts independientes, mismos inputs fijados ⇒ hash idéntico de ISO/img | E2/E3 same-host | Beta gate |
| Tor sin divergencia | torrc efectivo = defaults/stock salvo opt-ins avisados; bootstrap y navegación sin fingerprint nuevo | E2/E3 (binario real local) | G-10 |

---

## 5. El techo: qué falta para el máximo, en orden

Orden por riesgo reducido por unidad de esfuerzo, no por vistosidad.
Cada ítem incluye su criterio de aceptación; «implementado» sin ese
criterio no cierra nada.

### P0 — Sin esto no hay claim de seguridad, solo experimental

1. **Cadena de arranque autenticada (G-01).** Ceremonia de clave real,
   MOK enrolada en la Lenovo, UKI (kernel+initrd+cmdline) firmado y
   verificado por firmware, `protected=true` solo entonces. Aceptación:
   negativos de §4 en hardware, incluido prompt falso imposible de
   presentar como bueno, y procedimiento de recuperación que no enseñe a
   desactivar Secure Boot como «arreglo».
2. **Clave offline de release (G-03).** Ceremonia ejecutada, huella
   publicada por canal independiente, firma de imágenes/updates y
   verificación fail-closed. Aceptación: espejo comprometido simulado
   (imagen+hashes sustituidos) rechazado por el verificador.
3. **Presencia agentd probada contra el ataque real (G-04).** Test con
   bus de sesión real y monitor uid 1000, suite sin tests que codifiquen
   el canal inseguro, evidencia en GNOME/Lenovo. Aceptación: el ataque de
   §4 falla; sin canal seguro, la acción se niega.
4. **Evidencia física completa (G-06).** Wizard, Secure, Normal, BORRAR,
   negativos de tamper, firewall con captura, USBGuard con dispositivo
   real, soak con Vega/Wi-Fi bajo `iommu=force`+lockdown. Aceptación:
   paquete de evidencia §7 archivado y reproducible por otra persona.

### P1 — Antes de beta pública

5. **Anti-rollback autenticado** (suelo firmado/TPM NV/variable UEFI con
   su propio análisis de amenazas; una variable editable sin autenticar
   es teatro). Aceptación: replay de SYSTEM antiguo rechazado en Lenovo.
6. **Confinamiento de las units sin MAC.** Perfiles AppArmor nombrados
   para los guards longevos (dns/killswitch/stingray) y reducción de
   capabilities: fuera `CAP_SETUID/SETGID` de los guards (helper de sesión
   vía socket agentd), revisar cada `CAP_DAC_OVERRIDE` contra
   `ReadWritePaths=`/grupo. Aceptación: intentos de escape por unit en
   sesión real, no solo `systemd-analyze`.
7. **Fallo cerrado de red.** Dependencia real (no solo ordenación) entre
   firewall y NetworkManager, o estado degradado imposible de ignorar.
   Aceptación: inyección de fallo sin ventana de egress.
8. **Defaults de sensores medidos (G-09).** Estado por defecto de
   cámara/mic/GPS en la imagen, único y documentado sin contradicciones;
   si el default es «encendido», decirlo antes de la descarga, no en una
   nota al pie.
9. **Consistencia mecánica del set de hardening.** Test CI que fije
   iguales las cinco copias del set cmdline y que confronte
   `security-policy.json` con lo realmente impuesto: cada clave de la
   política lleva nivel E y referencia a mecanismo, o sale de la política.
   Una política que promete Landlock/hidepid/IMA sin código es un pasivo,
   no un activo.
10. **Reproducibilidad cross-host** y SBOM/fuente que casen con la imagen
    enviada (oferta GPL real, revisión de firmware no libre por blob).

### P2 — Mejoras con coste, solo con medición

11. **`lockdown=confidentiality`** como entrada opt-in tras soak Lenovo
    (qué observabilidad se pierde, qué se gana de verdad frente a
    integrity en este modelo de amenaza).
12. **`hidepid`** con unidad de remount + regresión polkit/GNOME, o
    renuncia escrita y borrado de todo claim. Lo inaceptable es el estado
    intermedio actual en la política JSON.
13. **Landlock real** para daemons Marock si aporta sobre AppArmor+seccomp
    sin duplicar política que nadie mantiene; con test de escape.
14. **TPM2** como factor adicional (sellado a PCRs de firmware+Secure
    Boot) con recovery offline obligatoria y análisis de qué pasa al
    cambiar firmware/UKI. Nunca único factor, nunca claim de «medido =
    seguro»: medir no es impedir.
15. **IMA/fs-verity/composefs** solo si cubren algo que dm-verity no cubre
    (p. ej. ejecutables de persistencia) sin romper overlay/persistencia;
    appraisal completa de cada archivo es un proyecto, no un flag.
16. **Fuzzing y revisión externa** de las superficies propias (agentd,
    wizard, parsers de manifiesto/backup), mailbox de seguridad con PGP y
    SLA de parcheo (R-14/G-30), proceso de seguimiento de CVE upstream
    con lag medido (R-18). E5 no se compra con un logo: es alcance,
    hallazgos y respuesta publicados.

---

## 6. Lo que deliberadamente NO se añade

Endurecer también es negarse. Cada negativa protege una fuerza de §1:

- **Kernel propio/fork «Marock Kernel» como claim.** Sin pipeline de firma
  y cadencia CVE propias, un fork pierde módulos firmados y parches
  upstream: más superficie, menos seguridad. El fragmento de config es
  política auditable, no un kernel enviado.
- **Desactivar user namespaces** (rompe el sandbox del navegador),
  **`mitigations=off`** (jamás), **`module.sig_enforce=1` a ciegas**,
  **SELinux sobre AppArmor**, **`lsm=` a mano**, **BPF LSM casero**.
- **Criptografía propia**, formatos de vault inventados sin revisión,
  «ofuscación» de secretos en el repo o en la cmdline. Secretos: nunca en
  repo, cmdline, logs ni artefactos de build.
- **Trucos Tor que divergen de Tails** (pins, rotaciones, directivas
  exóticas) presentados como anonimato extra: encogen el conjunto.
- **Antivirus por firmas / anti-rootkit / «escaneo de amenazas»** como
  garantía. La defensa declarada es inmutabilidad, confinamiento,
  egress-deny y amnesia; un documento malicioso aún puede atacar a su
  visor dentro de su sandbox hasta el reinicio, y se dice así.
- **Denegación plausible, borrado forense garantizado, anti-coerción**
  como claims: el layout LUKS es visible, la flash retiene celdas y la
  coerción está fuera del alcance de cualquier software. Duress PIN es
  una herramienta con límites, no un escudo legal ni físico.
- **Telemetría, contadores de visitas, «diagnóstico» que sale de la
  máquina.** En un sistema de privacidad, el canal de medición es una
  fuga con buena prensa.
- **Circunvención de facturación de operadora** disfrazada de
  Anti-Chupón: es contabilidad transparente y denegación, nada más.

---

## 7. Protocolo de verificación y paquete de evidencia

Para subir cualquier fila de §4 a E3/E4. Sin paquete, no subió.

### 7.1 Contenido mínimo del paquete

- Hash SHA-256 de la imagen probada, commit del árbol, modo
  (Normal/Secure/Setup), hardware (modelo, Wi-Fi concreto, BIOS si se
  conoce), fecha y quién probó.
- Salida cruda de cada comprobación y de cada **negativo** (el intento
  que debía fallar, fallando), no solo el resumen «OK».
- Regresiones de uso en la misma sesión: Tor Bootstrap, navegación,
  Wi-Fi, pantalla Vega, audio, apps de la suite, apagado limpio.
- Desviaciones y sorpresas registradas como bug de código o de doc, no
  como «esperado» a posteriori.

**Redacción obligatoria antes de compartir:** `/proc/cmdline` contiene
`marock.system_uuid=…` (identificador persistente de instalación), y
seriales USB, MAC, UUID LUKS y nombres de red identifican la máquina.
Nada de eso va a tickets, capturas ni paquetes públicos.

### 7.2 Comprobaciones de sesión (solo lectura, Secure)

```sh
cat /sys/kernel/security/lockdown        # esperar [integrity]
ls /sys/kernel/iommu_groups              # no vacío bajo iommu=force
sysctl kernel.yama.ptrace_scope kernel.kexec_load_disabled \
       kernel.dmesg_restrict kernel.kptr_restrict \
       net.ipv4.conf.all.rp_filter vm.swappiness
grep -o 'lockdown=[^ ]*\|iommu=[^ ]*\|marock.mode=[^ ]*' /proc/cmdline
aa-status                                # agentd en enforce, resto upstream
nft list ruleset                         # tablas Marock + Tails, políticas
lsmod | grep -E 'qmi_wwan|firewire|zram|btusb'   # esperar: nada
findmnt /tmp /var/tmp                    # tmpfs nosuid,nodev,noexec
swapon --show                            # esperar: vacío
usbguard list-devices                    # insertados tras boot: block
```

Estas salidas prueban *estado*, no *resistencia*: deben acompañarse de los
negativos de §4 (tamper, BadUSB, captura de red, monitor del bus,
inyección de fallo). Un script de chequeo cuyo criterio contradice la
política (p. ej. exigir `iommu=on` cuando se envía `iommu=force`, o
fallar si `thunderbolt` está cargado cuando la política lo deja cargable)
produce rojos que significan «el arnés discrepa», no «falta el control»:
se lee línea a línea y se arregla el arnés antes de citar su exit code.

### 7.3 Cadencia

- Cada imagen candidata: §4 completo en QEMU (E3) + subconjunto físico en
  Lenovo (E4) antes de cualquier claim nuevo.
- Cada cambio en cmdline/sysctl/modprobe/firewall/agentd: su fila de §4
  re-ejecutada; el test que se pone rojo sin el control va en el mismo
  commit que el control.
- Cada release de Tails upstream: re-verificar base (versión, kernel,
  torrc, perfiles AppArmor, USBGuard) antes de heredar claims viejos.

---

## 8. Marcador sin mentiras

Si se quiere un número, que sea un instrumento interno, no un titular:

- Denominador fijo = filas de §4. Cada fila puntúa por nivel E alcanzado
  (E0=0 … E4=1, E5 solo con auditoría externa del alcance).
- **Techo por P0:** con cualquier gate P0 de §5 abierto, el marcador
  publicado es «experimental, NO-GO», sin número. Un promedio que esconda
  G-01 detrás de sysctls es exactamente el teatro de §2 con aritmética.
- Ningún marcador llega a «perfecto» por construcción: firmware/hardware
  comprometido, coerción, correlación global de tráfico y frase débil
  quedan fuera del alcance declarado en el threat model, y un sistema
  honesto los nombra en vez de puntuarlos como cero riesgo.
- El número, cuando exista, se publica con fecha, imagen, denominador y
  filas que faltan. Sin eso, es marketing.

Hoy, con G-01/G-03/G-04/G-06 abiertos y sin evidencia E4 completa, la
única nota publicable es la del estado: **0.3.0-experimental, NO-GO**.

---

## 9. Claims: permitidos y prohibidos

### Permitidos hoy (con su calificador, siempre)

- «Derivado de Tails 7.19.1; kernel firmado upstream con delta
  documentado de cmdline/sysctl/modprobe en Secure/Setup; Normal conserva
  parámetros de arranque upstream y añade el overlay de apps.»
- «Secure Mode experimental: BOOT+SYSTEM LUKS2, contraseña única en TTY,
  dm-verity+manifiesto firmado impuestos en código con clave por
  instalación; ESP sin autenticar y sin evidencia física completa aún.»
- «Capa nftables experimental sobre el enforcement Tor de Tails, con
  modos de bloqueo LAN y contabilidad Anti-Chupón; sin prueba de fugas en
  hardware todavía.»
- «Amnesia por defecto, sin swap ni hibernación, persistencia cifrada
  opcional con frase separada.»

### Prohibidos hasta que su gate cierre con evidencia

«Stable», «production-ready», «auditado», «arranque autenticado/verificado»,
«Secure Boot protegido» (por enrolar una MOK), «descarga/actualización
firmada», «más anónimo que Tails», «a prueba de fugas», «kernel
endurecido/exclusivo», «hidepid/Landlock/IMA» como hechos, «identidades
como usuarios separados», cualquier precio justificado por un valor de
seguridad no probado.

### Prohibidos siempre

«Inquebrantable», «inhackeable», «10/10» como propiedad del producto,
«grado militar», «anónimo» como absoluto, «borrado forense garantizado»,
«denegación plausible», «anti-NSA» y equivalentes. No porque Marock sea
débil, sino porque ningún software sobre hardware ajeno puede prometer
eso, y prometerlo es la primera grieta: la de la confianza.

Lo cobrable, cuando los gates lo permitan, será hardware, provisionado y
prueba en máquina nombrada, soporte que distinga un efecto del blindaje
de un bug, y auditoría independiente realmente encargada — nunca cerrar
código GPL ni vender adjetivos.

---

## 10. Plantilla para controles futuros

Copiar por control nuevo o modificado; sin rellenar, no entra.

```markdown
### <Control> — <R-xx/G-xx>
- Amenaza:
- Mecanismo (archivo/unit/cmdline, modo):
- Superficie que cierra:
- Prueba negativa (comando/intento y fallo esperado):
- Evidencia (nivel E, imagen/commit, hardware, fecha, enlace):
- Coste / regresión vigilada:
- Límite residual:
- Claim permitido exacto:
```

**Definición de hecho para cualquier claim nuevo:** ficha completa (§1.1)
+ fila en §4 con su negativo en verde al nivel citado + paquete §7 si se
dice «probado» + actualización de [`grietas.md`](grietas.md) y del copy
que lo mencione, en el mismo cambio. Si el claim no sobrevive a esa
lista, no era un claim: era teatro esperando fecha.
