# Marock Linux — Hardware y compatibilidad (producto)

> **Regla de oro comercial:** solo se vende como «compatible» lo que tiene
> evidencia física registrada en la matriz de §7. Todo lo demás es
> «esperado» o «sin probar», y así debe decirse en la página de venta,
> el empaque y el soporte. Marock hoy es **experimental**: no es
> «stable», no está auditado por terceros y **no** tiene Secure Boot
> reclamable todavía (§5). Venderlo como producto real exige cerrar las
> puertas de §8, no cambiar el texto.

Base actual: Tails 7.19.1 (kernel 6.12.122), x86_64/UEFI. Detalle técnico
completo y fuentes: `docs/compatibility-lenovo.md`. Estado revisado
2026-12-18 contra `docs/product/grietas.md`: dm-verity en Secure, el
flujo MOK guiado y el wipe completo de particiones existen **en código**,
pero G-04 (presencia), G-31 (layout real MAROCKLIVE) y G-32 (remanencia)
siguen sin evidencia física completa en la Lenovo. El NO-GO de venta
como producto real sigue vigente.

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
  de boot. El wizard asume **distribución US** (sin eco, mínimo 14
  caracteres): en teclados ES/LatAm los símbolos de la frase pueden no
  coincidir con la tecla impresa; probarlo antes de fijar la contraseña
  y registrar el layout en la fila de §7. Layouts exóticos, por modelo.
- Corriente AC durante el aprovisionamiento: el wipe completo (G-32) y
  el `luksFormat` tardan minutos; un corte a mitad deja instalación
  interrumpida (recuperable con BORRAR, aún sin evidencia física).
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
- La imagen instaladora ocupa 2.824 MiB (ESP 256 + MAROCKLIVE 2.560 +
  margen); el wizard exige ≥4.624 MiB libres (BOOT 512 + SYSTEM 4.096 +
  16) y él mismo pide «USB de 16 GiB o más». Total provisionado sin
  persistencia: ~7,3 GiB. Un stick de 8 GB (suelo de Tails stock) **no**
  es tamaño vendible para Marock: no deja persistencia útil ni margen
  de desgaste. Persistencia opcional, en el espacio libre restante.
- Flasheo: **Rufus modo DD** o balenaEtcher (la `.img` instaladora es
  DD; la ISO de transporte va en modo ISO de Rufus, no DD).
- Si se vende el stick preinstalado: cada unidad sale con contraseña de
  boot **sin crear** (el wizard del primer arranque la crea el cliente),
  hash SHA-256 de la imagen impreso y verificación de integridad antes
  del envío. Ojo: hoy ese hash va **sin firmar** (G-03); impreso en el
  mismo paquete que el stick solo detecta corrupción, no sustitución
  por quien controle el paquete. La huella debe publicarse también por
  un canal independiente y, cuando exista la clave offline, firmarse. Nunca vender un stick ya aprovisionado con una
  contraseña conocida por el vendedor.
- Vida útil: sticks baratos mueren; ofrecer reemplazo y documentar que
  sin contraseña de recuperación, stick muerto = datos cifrados perdidos.
- **Stick reutilizado ≠ stick sanitizado (G-32).** El wizard sobrescribe
  lógicamente BOOT/SYSTEM/PERSIST completas antes de `luksFormat`, pero
  el wear-leveling flash puede retener celdas viejas inalcanzables y el
  espacio **sin asignar** del stick no se borra por defecto (en una
  Kingston de 64 GB pueden quedar decenas de GiB con datos previos
  recuperables). Para venta: stick nuevo de lote registrado; nunca
  anunciar «borrado seguro» de un stick usado. El wipe añade minutos
  según el stick: medirlo por modelo y publicarlo, no prometer un tiempo.
- QA por lote antes de vender preinstalado: capacidad real verificada
  (sticks falsificados declaran más de lo que tienen), velocidad de
  escritura sostenida registrada, hash de imagen verificado tras flashear
  y arranque Normal de humo en la unidad de referencia. Un lote que no
  pasa QA no se vende «con descuento»: se descarta.

## 5. Secure Boot y MOK: estado real y UX de enrolamiento

**Estado hoy (honesto):** no existe clave de firma Marock real, ningún
GRUB/UKI Marock firmado con clave real y ninguna MOK enrolada en
hardware. El pipeline de firma está probado solo con claves desechables
(`boot/uefi/README.md`) y existe un flujo MOK guiado en la app, pero su
estado es siempre `protected=false`: enrolar una clave hoy **no**
autentica `grub.cfg`, cmdline, initrd ni squashfs; Secure Boot activado
autentica solo shim/GRUB/kernel de Tails. Por tanto:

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
intacto, B5 Secure con contraseña correcta/incorrecta, B6 Secure Boot+MOK (cuando exista clave), B7 layout real
ESP+MAROCKLIVE+BOOT+SYSTEM sin fallback al instalador (G-31), B8 tamper
dm-verity fail-closed, B9 presencia GUI/tty sin código por notificación
(G-04), B10 wipe/remanencia y tiempo real (G-32), B11 instalación
interrumpida + BORRAR sin reflashear, B12 Normal con stick provisionado
y BOOT/SYSTEM/PERSIST sellados, F1 firmware presente
en imagen, G1 gráficos sin `nomodeset`, W1–W4 Wi-Fi/MAC
aleatoria/soak/Ethernet, P1–P2 apagado y periféricos. QEMU verde no
sustituye ninguna de estas en hardware: la fila se queda 🟡/⬜.

## 8. Puertas antes de vender como producto real

1. Wizard + Secure Mode probados **físicamente** en la Lenovo (hoy solo
   QEMU/OVMF) y en ambas variantes Wi-Fi o declarar la no probada.
2. Clave MOK real generada offline, GRUB/UKI firmados, enrolamiento y
   rechazo sin enrolar evidenciados (B6).
3. dm-verity + manifiesto firmado ya impuestos en código en la ruta
   Secure, pero con clave **por instalación** dentro del BOOT cifrado:
   autentica SYSTEM contra escritura sin la contraseña, no prueba
   origen oficial. Falta evidencia física (tamper en Lenovo, B8), clave
   offline de release y segunda auditoría independiente sin NO-GO.
   G-04/G-31/G-32 cerradas con evidencia física, no solo con tests.
4. Hash de imagen reproducible entre hosts (CI = local) publicado.
5. Soporte definido: canal, repuestos de stick, política de
   devolución, y texto legal de límites (cifrado ≠ anonimato garantizado;
   contraseña olvidada sin recuperación = datos perdidos).
6. Página de venta alineada con esta matriz: lo ⬜ no se anuncia.

## 9. Afirmaciones permitidas / prohibidas

**Permitidas hoy:** «experimental», «derivado de Tails 7.19.1 (imagen
base verificada por hash y firma upstream en el build)», «BOOT y SYSTEM
cifrados LUKS2 en el USB instalado», «dm-verity verificado en Secure
(clave por instalación, sin prueba de origen oficial)», «Normal Mode
usable sin desbloquear los datos cifrados», «probado en la Lenovo del
fundador (boot Normal, Wi-Fi, audio; Secure aún no)».

**Prohibidas hasta evidencia:** «stable», «auditado», «Secure Boot»,
«tan anónimo como Tails», «compatible con cualquier PC», «anti-Stingray
celular» (sin SDR/módem no se detecta un IMSI catcher; la defensa es
matar WWAN + anti evil-twin Wi-Fi), «irrompible/blindado total» como
garantía.

## 10. Niveles de oferta y precio justificable (cuando §8 cierre)

La GPL permite cobrar por el medio, el QA y el soporte; no permite
vender exclusividad sobre el código. Todo nivel incluye el código fuente
(o la oferta escrita que exija la licencia de cada componente) y el
comprador puede copiarlo y redistribuirlo. El precio se justifica por
costes reales, nunca por un «valor» inventado ni por promesas de
anonimato:

| Nivel | Qué paga el cliente | Qué NO incluye |
|---|---|---|
| **DIY (gratis)** | Descarga + hash; flashea su propio stick | Soporte garantizado, stick probado |
| **Stick preinstalado** | Medio nuevo de lote QA (§4), flasheo, verificación de hash, embalaje/envío, garantía del medio | Contraseña creada por el vendedor, «borrado seguro», Secure Boot |
| **Stick + acompañamiento** | Lo anterior + sesión guiada de primer arranque/enrolamiento MOK y soporte con SLA escrito | Recuperación de contraseña olvidada, anonimato garantizado |
| **Flota / auditoría** | Unidades por lote con matriz §7 por variante, registro de evidencia y financiación explícita de auditoría externa | Certificación que la auditoría no haya emitido |

Fórmula pública de precio: medio + QA por lote + envío + horas de
soporte incluidas + reserva de garantía/auditoría + impuestos. Si un
componente no se puede desglosar, no se cobra como premium.

Reglas de honestidad comercial de cualquier nivel de pago:

- El desglose se publica con el precio (qué parte es medio, QA, soporte
  y reserva); sin desglose no hay «premium», hay sobreprecio opaco.
- El soporte se define por escrito antes de cobrar: canal, horario,
  tiempo de **primera respuesta** (no de resolución garantizada),
  vigencia atada a la versión de Tails base y qué pasa cuando upstream
  publica un parche de seguridad (G-30).
- La garantía cubre el **medio y el aprovisionamiento**, nunca los
  datos: contraseña olvidada sin clave de recuperación, stick perdido
  o borrado por el cliente no son eventos garantizables, y eso se dice
  antes del pago, no en la letra pequeña posterior.
- Ningún nivel cobra por «anonimato», «blindaje» ni por la marca de
  terceros; se cobra por trabajo verificable (QA, evidencia, soporte).
- Si una puerta de §8 se reabre (p. ej. G-04), la venta del nivel
  afectado se pausa y se avisa a los compradores; no se sigue vendiendo
  con el texto anterior.

## 11. Comparativa honesta

| | Tails stock | USB cifrado genérico | Marock hoy |
|---|---|---|---|
| Anonimato | Conjunto de anonimato grande, código revisado públicamente | Ninguno (solo cifra datos) | Hereda Tor/Tails, pero apps/wallpaper lo distinguen en LAN; **no** «más anónimo que Tails» |
| Cifrado del sistema | Persistencia cifrada opcional | Volumen de datos | BOOT+SYSTEM LUKS2 + dm-verity (clave por instalación) |
| Madurez | Release estable upstream | Producto maduro | **Experimental, NO-GO de venta**, sin auditoría externa |
| Secure Boot | Soportado upstream | N/A | Sin clave Marock real; `protected=false` |
| Actualizaciones | Canal firmado upstream | Del fabricante del volumen | Sin clave de firma Marock hoy (G-03): updates no autenticados |
| Recuperación | Persistencia con su passphrase | Según el volumen | Clave de recuperación offline opcional del wizard; sin ella, contraseña olvidada = Secure inaccesible |
| Cuándo elegirlo | Anonimato probado hoy | Guardar archivos cifrados | Probar el blindaje extra aceptando el riesgo experimental |

## 12. Checklist legal/comercial antes de cobrar

- [ ] Licencias: oferta de fuentes GPL/LGPL por componente y revisión de
  redistribución comercial de cada blob de firmware cerrado (G-29).
- [ ] Marcas: sin logos ni implicación de respaldo de Tails, Lenovo,
  Kingston o AMD; «compatible con» solo con fila ✅ en §7.
- [ ] Consumidor: garantía del medio, devoluciones, impuestos y texto de
  límites (cifrado ≠ anonimato; contraseña olvidada = datos perdidos;
  stick reutilizado ≠ sanitizado) revisados para la jurisdicción de venta.
- [ ] Seguridad: buzón de divulgación y SLA de parcheo tras cada release
  de Tails (G-30); sin eso no hay suscripción de soporte vendible.
- [ ] Privacidad de la venta: cobrar sin exigir identidad innecesaria y
  sin telemetría en el producto; el registro QA (§6) guarda lote/BIOS/
  variante, nunca contraseñas ni datos del cliente.
- [ ] Exportación/criptografía: revisar restricciones de exportación y
  de uso de cifrado de la jurisdicción de destino antes de enviar
  sticks preinstalados; no asumir que «es GPL» resuelve eso.
- [ ] Accesibilidad e idioma: wizard TTY en español con teclado US es
  una barrera real; declararla en la oferta y no vender acompañamiento
  en un idioma que el soporte no atienda de verdad.

## 13. Registro por unidad/lote (plantilla QA)

Sin este registro no hay fila ✅ en §7 ni stick vendible como probado.
Nunca contiene contraseñas, claves de recuperación ni datos del cliente:

| Campo | Valor |
|---|---|
| Fecha / operador | |
| Equipo, BIOS, variante Wi-Fi (PCI ID) | |
| Stick: marca, modelo, lote, capacidad real verificada | |
| Imagen: versión + SHA-256 + canal de publicación del hash | |
| Pruebas pasadas (IDs de §7/§8 de compatibility-lenovo) | |
| Tiempos: arranque frío, desbloqueo, wipe completo | |
| Fallos y negativos observados (fail-closed incluidos) | |
| Estado final: 🟡/✅/❌ y quién lo firma | |
