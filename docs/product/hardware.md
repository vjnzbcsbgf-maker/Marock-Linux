# Marock Linux — Hardware y compatibilidad (producto)

> **Regla de oro comercial:** solo se vende como «compatible» lo que tiene
> evidencia física registrada en la matriz de §7. Todo lo demás es
> «esperado» o «sin probar», y así debe decirse en la página de venta,
> el empaque y el soporte. Marock hoy es **experimental**: no es
> «stable», no está auditado por terceros y **no** tiene Secure Boot
> reclamable todavía (§5). Venderlo como producto real exige cerrar las
> puertas de §8, no cambiar el texto.

Base actual: Tails 7.19.1 (kernel 6.12.122), x86_64/UEFI. Detalle técnico
completo y fuentes: `docs/compatibility-lenovo.md`.

---

## 1. Hardware objetivo y niveles de soporte

| Nivel | Qué significa | Hardware hoy |
|---|---|---|
| **A — Objetivo probado** | Arranque físico verificado en la unidad real, con registro | Lenovo IdeaPad **L340-15API** (Ryzen 7 3700U / Vega 10) del fundador: boot UEFI desde USB, escritorio, Wi-Fi y audio OK (2026-12-17) |
| **B — Esperado** | Mismo modelo/variantes según especificaciones y probes de terceros, sin prueba propia | Otras unidades L340-15API (ambas variantes Wi-Fi, §3) |
| **C — Probablemente funciona** | x86_64 UEFI genérico donde Tails arranca | Cualquier PC UEFI 64-bit con ≥4 GB RAM; **sin garantía Marock** |
| **No soportado** | No vender, no prometer | ARM/Apple Silicon, BIOS Legacy/CSM como ruta principal, 32-bit, arranque desde disco interno |

El instalador Marock se aprovisiona **en el mismo USB** (particiones
cifradas BOOT + SYSTEM creadas por el wizard TTY de primer arranque).
El disco interno no se toca: esa es una promesa de producto y también
una prueba obligatoria por modelo (matriz B4).

## 2. Requisitos mínimos del equipo

- CPU x86_64, **UEFI** (no Legacy), USB Boot activado.
- **RAM: 4 GB mínimo, 8 GB recomendado** (Tails + Tor Browser; el
  desbloqueo Argon2id también consume memoria temporal).
- Puerto **USB-A 3.x** preferido para el stick de arranque (en la
  Lenovo: 2× USB-A 3.1 Gen 1 + 1× USB-C 3.1 Gen 1 solo datos).
- Teclado funcional en GRUB/initramfs: es donde se teclea la contraseña
  de boot; layouts exóticos deben probarse por modelo.
- Ethernet (Realtek RTL8111/8168, `r8169`) recomendado como respaldo de
  red y para la primera configuración.

## 3. Lenovo L340-15API: variantes que importan

Lenovo vendió este modelo con **dos tarjetas Wi-Fi distintas**. La imagen
debe llevar firmware para ambas o la mitad de las unidades se queda sin
red. Identificar la tarjeta antes de diagnosticar cualquier problema:

| | Variante A | Variante B |
|---|---|---|
| Tarjeta | Qualcomm QCA9377 (`168c:0042`) | Realtek RTL8821CE (`10ec:c821`) |
| Driver | `ath10k_pci` | `rtw88_8821ce` |
| Firmware Debian | `firmware-atheros` (`ath10k/QCA9377/hw1.0/…`) | `firmware-realtek` (`rtw88/rtw8821c_fw.bin`) |
| Bluetooth | `0cf3:e500` (Marock lo apaga al boot) | `0bda:c024` (idem) |
| Riesgo conocido | 1×1 802.11ac, sin más | Reportes upstream de freezes por power-save en otros portátiles; exige soak ≥4 h (matriz W3) antes de vender esta variante como probada |

GPU **Radeon RX Vega 10** (Picasso, `1002:15d8`): driver `amdgpu` +
`firmware-amd-graphics` (archivos `picasso_*`). Tails documenta un fallo
GDM en la familia Vega con workaround `iommu=soft`; Marock **no** lo
activa por defecto (debilita el aislamiento DMA del IOMMU) y solo se
ofrece como entrada de rescate si una unidad lo reproduce.

Firmware cerrado dentro de la frontera de confianza (declararlo, no
ocultarlo): microcódigo AMD, firmware GPU/Wi-Fi/Bluetooth y AMD PSP.
Marock no es una pila 100 % libre.

## 4. USB: requisitos del stick (lo que se vende/entrega)

- **16 GB mínimo, 32 GB recomendado**, USB 3.x de marca reconocida
  (la unidad probada es Kingston 64 GB). Sticks lentos = desbloqueo
  Argon2id y lecturas squashfs dolorosas; medir tiempo de arranque por
  modelo de stick antes de venderlo preinstalado.
- La imagen instaladora ocupa ~2.8 GB; el wizard crea BOOT cifrado
  512 MiB + SYSTEM cifrado 4 GiB + persistencia opcional en el espacio
  libre del mismo stick.
- Flasheo: **Rufus modo DD** o balenaEtcher (la `.img` instaladora es
  DD; la ISO de transporte va en modo ISO de Rufus, no DD).
- Si se vende el stick preinstalado: cada unidad sale con contraseña de
  boot **sin crear** (el wizard del primer arranque la crea el cliente),
  hash SHA-256 de la imagen impreso/QR y verificación de integridad
  antes del envío. Nunca vender un stick ya aprovisionado con una
  contraseña conocida por el vendedor.
- Vida útil: sticks baratos mueren; ofrecer reemplazo y documentar que
  sin contraseña de recuperación, stick muerto = datos cifrados perdidos.

## 5. Secure Boot y MOK: estado real y UX de enrolamiento

**Estado hoy (honesto):** no existe clave de firma Marock real, ningún
GRUB/UKI Marock firmado con clave real y ninguna MOK enrolada en
hardware. El pipeline de firma está probado solo con claves desechables
(`boot/uefi/README.md`). Por tanto:

- **No** se anuncia «compatible con Secure Boot» en ningún material.
- Con Secure Boot activado, el firmware puede rechazar binarios Marock;
  con Secure Boot desactivado, nada se verifica. Ambas cosas se dicen.
- «Desactiva Secure Boot» **nunca** es la instrucción por defecto del
  producto; como mucho, paso experimental etiquetado como tal.

**UX objetivo cuando exista la clave (flujo de venta):**

1. El cliente verifica la huella SHA-256 del certificado MOK contra la
   publicada en la web/release notes (canal distinto al del stick).
2. Desde Marock Normal Mode: `sudo mokutil --import marock-mok.der`,
   crea una contraseña de un solo uso.
3. Reinicia: MokManager (shim) → **Enroll MOK → Continue → Yes** →
   contraseña → reinicia. Si MokManager no aparece, no hubo
   enrolamiento; no asumir que sí.
4. Verificación guiada en la app: `mokutil --sb-state` = enabled y la
   clave Marock en `--list-enrolled` con la huella esperada.
5. Deshacer: `mokutil --delete` + confirmación en MokManager; Secure
   Mode deja de arrancar bajo Secure Boot hasta re-enrolar.
6. Avisos: enrolar una MOK confía en todo lo firmado por esa clave en
   esa máquina; cambiar ajustes de Secure Boot puede disparar
   recuperación BitLocker en un Windows dual-boot.

Puerta de producto: Secure Boot solo se anuncia tras evidencia física
(matriz B6) en la Lenovo objetivo con la clave real.

## 6. Firmware del equipo: configuración recomendada

- UEFI (no Legacy/CSM), USB Boot activado.
- Contraseña de supervisor UEFI puesta; tapa de cámara cerrada.
- Arranque: **F12** menú de boot (Fn+F12 según modo hotkey), **F2**
  setup, o botón Novo con el equipo apagado.
- Registrar por unidad vendida/probada: versión de BIOS, variante
  Wi-Fi, modelo de stick. Sin registro no hay «probado».
- Suspensión: no es ruta soportada (exposición de RAM); el producto se
  apaga, no se suspende.

## 7. Matriz de compatibilidad (plantilla de venta)

Una fila por combinación equipo + variante + stick. Estados permitidos:
**✅ Probado** (evidencia enlazada), **🟡 Parcial**, **⬜ Sin probar**,
**❌ Falla conocida**. Nada pasa a ✅ sin fecha, unidad y registro.

| Equipo / variante | BIOS | Stick | Normal boot | Wizard + Secure boot | Wi-Fi | Audio | Cámara/mic kill | Persistencia | Secure Boot+MOK | Estado | Evidencia |
|---|---|---|---|---|---|---|---|---|---|---|---|
| L340-15API (unidad fundador) | ⬜ registrar | Kingston 64 GB | ✅ 2026-12-17 | ⬜ pendiente físico | ✅ | ✅ | ⬜ | ⬜ | ❌ sin clave real | 🟡 Parcial | Prueba física 2026-12-17 |
| L340-15API QCA9377 (otras) | | | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ Sin probar | |
| L340-15API RTL8821CE | | | ⬜ | ⬜ | ⬜ soak 4 h | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ Sin probar | |
| Otro x86_64 UEFI | | | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ | ⬜ Sin probar | |

Pruebas mínimas por fila nueva (detalle en
`docs/compatibility-lenovo.md` §8): B1 boot Normal, B4 disco interno
intacto, B5 Secure con contraseña correcta/incorrecta/manipulado,
F1 firmware presente en imagen, G1 gráficos sin `nomodeset`,
W1–W4 Wi-Fi/MAC aleatoria/soak/Ethernet, P1–P2 apagado y periféricos.

## 8. Puertas antes de vender como producto real

1. Wizard + Secure Mode probados **físicamente** en la Lenovo (hoy solo
   QEMU/OVMF) y en ambas variantes Wi-Fi o declarar la no probada.
2. Clave MOK real generada offline, GRUB/UKI firmados, enrolamiento y
   rechazo sin enrolar evidenciados (B6).
3. dm-verity + manifiesto firmado aplicados en la ruta Secure (hoy no
   impuestos) y segunda auditoría independiente sin NO-GO.
4. Hash de imagen reproducible entre hosts (CI = local) publicado.
5. Soporte definido: canal, repuestos de stick, política de
   devolución, y texto legal de límites (cifrado ≠ anonimato garantizado;
   contraseña olvidada sin recuperación = datos perdidos).
6. Página de venta alineada con esta matriz: lo ⬜ no se anuncia.

## 9. Afirmaciones permitidas / prohibidas

**Permitidas hoy:** «experimental», «basado en Tails 7.19.1 verificado»,
«BOOT y SYSTEM cifrados LUKS2 en el USB instalado», «Normal Mode usable
sin desbloquear los datos cifrados», «probado en la Lenovo del fundador
(boot, Wi-Fi, audio)».

**Prohibidas hasta evidencia:** «stable», «auditado», «Secure Boot»,
«tan anónimo como Tails», «compatible con cualquier PC», «anti-Stingray
celular» (sin SDR/módem no se detecta un IMSI catcher; la defensa es
matar WWAN + anti evil-twin Wi-Fi), «irrompible/blindado total» como
garantía.
