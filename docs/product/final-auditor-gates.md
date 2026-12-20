# Marock Linux — Gates del auditor final: checklist de evidencia GO / NO-GO para vender a $125

> **Frente 12.1/60 · 2026-12-19 · Veredicto hoy: NO-GO.**
> No se vende Marock a $125 — ni a ningún precio — como producto
> terminado, «stable», auditado o con garantía de anonimato mientras
> cualquier gate BLOCKER de este checklist esté en ❌ o ⚠️.
> Este documento no autoriza la venta: define la evidencia que la
> autorizaría. Se cierra con evidencia fechada y hasheada, no con
> intención, código en árbol ni tests unitarios verdes.

Fuentes que este checklist consolida (no las sustituye):
`audits/final-audit.md` (Gate E experimental vs Gate P producción,
criterios A1–I3), `docs/product/auditoria-producto.md`,
`docs/product/grietas.md` (G-01…G-33), `docs/product/business-model.md`
§4–§4.4, `docs/product/licensing.md`, `releases/README.md`,
`SECURITY.md`, `ROADMAP.md` (Gate G6) y `CHANGELOG.md` [Unreleased].

---

## 0. Regla de decisión

1. **GO** solo si **todos** los gates BLOCKER están en ✅ con evidencia
   archivada según §2, el desglose de los $125 de §8 suma con costes
   reales fechados, y el auditor final firma §11 sobre **un artifact
   concreto** (nombre + SHA-256 + commit). Un GO no se hereda a la
   siguiente imagen: imagen nueva ⇒ se re-evidencian los gates de
   hardware, red y release que dependan de esos bytes.
2. **NO-GO** si cualquier BLOCKER está fallado, desconocido, sin
   probar, o evidenciado solo por afirmación de quien lo implementó.
   «Está en el árbol», «pasa en QEMU» y «arrancó una vez» no cierran
   un gate de hardware ni de seguridad.
3. Los gates MAYOR deben estar en ✅ o aceptados por escrito en §11
   con justificación y fecha de revisión; un MAYOR aceptado se
   declara en la página de venta, no se esconde.
4. El precio no baja el listón, lo sube: $125 está **por encima** del
   tier «USB + Arranque Asistido» orientativo de
   `business-model.md` §4.1 (89–119 USD). Quien paga $125 espera un
   producto que funciona en su primer arranque, soporte real y
   claims probados. Si la evidencia solo sostiene «experimental»,
   el precio honesto es 0 + donación, no $125 con letra pequeña.
5. La GPL permite cobrar por copias, medio, verificación y soporte;
   no permite cerrar el código ni vender exclusividad. Nada de lo
   que sigue convierte el software en propietario ni impide que el
   comprador lo redistribuya.

**Permitido hoy (sin GO):** descarga gratuita etiquetada
`0.3.0-experimental`, donaciones sin contraprestación de producto,
lista de espera gratuita sin depósito ni cuenta atrás, y venta de
servicios genéricos (p. ej. una hora de consultoría) que no prometan
que Marock es seguro/estable. **Prohibido hoy:** checkout, preventa,
depósito, «beta de pago», tier premium y cualquier anuncio con
precio de producto.

## 1. Qué serían exactamente los $125 (definir antes de evidenciar)

Antes de marcar gates hay que fijar por escrito la oferta; sin
oferta definida no hay nada que auditar. Rellenar y fechar:

| Campo | Valor (rellenar) |
|---|---|
| Nombre de la oferta | |
| Qué recibe el comprador (medio, capacidad, guía, sesión, soporte: alcance y meses) | |
| Qué **no** recibe (exclusividad, anonimato garantizado, recuperación sin clave, auditoría inexistente) | |
| Artifact vendido (nombre exacto + SHA-256 + commit + base Tails) | |
| Hardware soportado declarado (modelos probados, no «cualquier PC») | |
| Precio total: $125 ¿con o sin envío e impuestos? Moneda y conversión MXN | |
| Garantía del medio / devolución / reposición (plazos) | |
| Soporte: canal, idioma, horario, tiempo de respuesta comprometido | |
| Fecha de caducidad de esta oferta (la imagen envejece con cada release de Tails) | |

Si la oferta es solo «la descarga» a $125, NO-GO automático: la
descarga es gratuita por diseño y por GPL la página debe decirlo
(`business-model.md` §4). Los $125 solo pueden pagar medio
verificado, trabajo humano, soporte, garantía y financiación
transparente de la auditoría externa — nunca escasez artificial
del software.

## 2. Estándar de evidencia (aplica a cada fila)

Cada ✅ exige, archivado junto al checklist o enlazado desde él:

- **Artifact:** nombre, SHA-256, commit y corrida CI que lo produjo.
- **Fecha y entorno:** QEMU/OVMF con versión, o hardware físico con
  modelo y versión de BIOS/firmware. QEMU nunca sustituye a la
  Lenovo en un gate de hardware.
- **Procedimiento y umbral definidos antes de probar**, salida cruda
  (log, captura de paquetes del lado host, `luksDump`, etc.), no
  solo foto de pantalla para propiedades criptográficas o de red.
- **Verificador distinto del autor** en los gates de release, firma
  y claims (quien construye no se auto-aprueba).
- **Resultado negativo incluido:** un gate de «falla cerrado» se
  evidencia con el intento que debió fallar y falló, no con el
  camino feliz.

Estados usados abajo: ✅ evidenciado · ⚠️ parcial / en árbol /
solo QEMU o unit · ❌ ausente o fallado. **El estado «hoy» es la
foto al 2026-12-19 y debe re-verificarse al firmar; no es evidencia.**

## 3. Foto honesta al 2026-12-19 (por qué hoy es NO-GO)

- Versión `0.3.0-experimental` sobre Tails 7.19.1; sin release
  «stable», sin auditoría externa, sin clave de firma de release
  (G-03), ESP sin autenticar hasta probar cadena MOK firmada
  (G-01, `protected=false`).
- Mejoras en árbol [Unreleased] (dm-verity impuesto en Secure con
  manifiesto por instalación, init-bottom fail-closed, presencia
  sin código por el bus) **no están** en la imagen 0.3.0 publicada;
  vender la imagen vieja con claims del árbol es NO-GO.
- G-04 (P0) reabierta por la auditoría 300: falta test con bus de
  sesión real, corregir el test que aún espera el canal inseguro y
  evidencia en GNOME/Lenovo real. G-31/G-32/G-33 arregladas o
  cubiertas en código, sin prueba QEMU/hardware completa.
- CI #29 verde el 2026-12-19 con imagen experimental, pendiente de
  la prueba física en la Lenovo IdeaPad L340-15API tras reflashear
  y reprovisionar (Setup → BORRAR → CREATE): reflashear solo no
  actualiza el initrd que Secure copió en la partición BOOT cifrada
  al provisionar, así que una prueba Secure sin reprovisionar no
  evidencia la imagen nueva. Tor sin conectar en la prueba anterior
  sigue sin causa discriminada (modo, reloj, bootstrap, GUI vs Tor
  Browser, bridge vs directo).
- Sin mecanismo de actualización/sincronización de BOOT: el cliente
  que pague quedaría con el Secure del día de la compra o obligado
  a reprovisionar destruyendo datos. Eso solo ya bloquea vender
  soporte/actualizaciones a $125.

## 4. Gate A — Producto que arranca y funciona en hardware real

| ID | Nivel | Gate | Evidencia exigida | Hoy |
|---|---|---|---|---|
| A-1 | BLOCKER | La imagen vendida arranca en la Lenovo IdeaPad L340-15API (Ryzen 7 3700U / Vega 10) en Normal **y** Secure, provisionada con esa misma imagen | Hoja `docs/prueba-lenovo-0.3.0.md` completa y fechada sobre el artifact vendido: GRUB (Normal por defecto, timeout 10 s), Greeter, escritorio, Wi-Fi, audio, gráficos; fotos/logs por paso | ⚠️ Normal arrancó (Wi-Fi/audio) en 0.1.0/CI #26; Secure+apps+Tor fallaron; CI #29 sin verificar en hardware |
| A-2 | BLOCKER | Wizard de primer arranque completo sin errores: Setup → BORRAR → CREATE, persistencia opt-in, recovery slot | Ejecución grabada/log en Lenovo + QEMU `wizard-interrupted` (G-33); ramas recovery/persistencia con respuestas reales, no solo `n`/`n` | ⚠️ Provisioning pasó en CI #25; BORRAR/recovery sin E2E |
| A-3 | BLOCKER | Las apps de la caja de herramientas GNOME abren y hacen su función; animaciones/escritorio sin degradar | Checklist por app en Lenovo (`docs/prueba-apps-0.3.0.md`) sobre el artifact vendido | ❌ Casi todas fallaban en CI #26 por falta de `/etc/marock`; arreglo sin verificar en hardware |
| A-4 | BLOCKER | Tor conecta y navega en tiempo razonable, en Normal y Secure | Hoja `docs/product/tor-lenovo-test.md` en una misma sesión: bootstrap %, reloj UTC, GUI vs Tor Browser, directo vs bridge; repetir en red distinta | ❌ No conectaba / lento; causa sin discriminar |
| A-5 | BLOCKER | Identidades aisladas funcionan como se anuncian (vault cifrado por identidad, home aislado, perfil Tor Browser separado) y sus límites están escritos | Prueba en Lenovo creando/usando/borrando una identidad + texto de límites (mismo uid/kernel/Tor; RAM sin persistencia desbloqueada; no es usuario de SO tipo GrapheneOS) | ⚠️ En código desde CI #27; allowlist/confirmación/AppArmor con huecos detectados; sin hardware |
| A-6 | MAYOR | Compatibilidad declarada = compatibilidad probada | Lista de modelos probados con BIOS; todo lo demás «no probado» en la página | ⚠️ Solo Lenovo objetivo; sin matriz |
| A-7 | MAYOR | Rendimiento aceptable en el hardware declarado (arranque, Tor, apps) | Tiempos medidos con método y hardware, o no se publica cifra | ❌ Sin medición publicable |

## 5. Gate B — Seguridad: ningún P0 abierto

| ID | Nivel | Gate | Evidencia exigida | Hoy |
|---|---|---|---|---|
| B-1 | BLOCKER | G-01 ESP/evil-maid: cadena firmada con MOK enrolado probada, o limitación declarada dondequiera que se describa Secure | Boot con Secure Boot + MOK en la Lenovo, `sbverify`/equivalente, prueba de manipulación de ESP detectada; si no, wording «sin verificar» en página, guía y caja | ❌ `protected=false`; MOK guiado sin cadena firmada probada |
| B-2 | BLOCKER | G-02 dm-verity impuesto en Secure en la imagen vendida (no solo en árbol) | Log verify-then-mount + bit-flip en squashfs/árbol/manifiesto ⇒ boot aborta, en QEMU y Lenovo | ⚠️ En árbol [Unreleased]; imagen 0.3.0 no lo impone |
| B-3 | BLOCKER | G-03 clave de firma de release offline real: ceremonia, backups, rotación/revocación | `docs/product/release-signing-ceremony.md` ejecutada; clave pública + fingerprint por dos canales; release firmada y verificada por no-autor (`releases/README.md`) | ❌ Tooling fail-closed listo; no existe clave ni release firmada |
| B-4 | BLOCKER | G-04 presencia: el código nunca viaja por el bus de sesión y un proceso uid 1000 no puede confirmar | Test con bus real + monitor `BecomeMonitor` capturando nada, suite verde sin el test inseguro, prueba en GNOME/Lenovo | ❌ Reabierta; test viejo aún falla |
| B-5 | BLOCKER | G-31 Secure en layout real (serial FAT corto de MAROCKLIVE) | Secure completo en Lenovo reprovisionada con la imagen vendida | ⚠️ Arreglo en código + unit; sin hardware |
| B-6 | BLOCKER | G-32 sin remanencia en claro en USB reutilizada | QEMU con patrón sembrado + tiempo real de sobrescritura en Kingston/Lenovo; decisión escrita sobre espacio no asignado y límite wear-leveling en la guía | ⚠️ Sobrescritura en código + unit; sin QEMU/hardware |
| B-7 | BLOCKER | Negativos de cifrado: passphrase errónea, GRUB edit/cmdline, `break=`, entradas Setup/Secure manipuladas ⇒ fail-closed, sin shell ni mount en claro | Logs de cada intento en QEMU y Lenovo (criterios B2/B3 de `audits/final-audit.md`) | ⚠️ Guardias en código; negativos físicos pendientes |
| B-8 | BLOCKER | Normal Mode sobre USB Secure no expone datos cifrados ni auto-monta LUKS | Prueba en Lenovo tras provisionar Secure | ⚠️ Diseñado; sin evidencia física completa |
| B-9 | BLOCKER | Firewall/Anti-Chupón/agentd funcionan en la sesión real y no debilitan Tor | Reglas nftables volcadas + captura del lado host: sin egress no-Tor (DNS/IPv4/IPv6/portal), contadores correctos, sin ACCEPT/REDIRECT de evasión | ❌ Fallaban en CI #26 (`agent.sock`, nftables); arreglo sin verificar |
| B-10 | MAYOR | P1 de `grietas.md` cerradas o aceptadas por escrito (backup symlinks, DHCP, cámara/mic, fingerprinting, DoH, persistencia, USBGuard, wipe de secretos en RAM) | Una fila por grieta con su evidencia o aceptación firmada en §11 | ⚠️ Varias en código; ninguna con evidencia completa |
| B-11 | MAYOR | Anti-rollback y actualización de BOOT/Secure sin destruir datos, o limitación declarada como coste del producto | Prueba de downgrade rechazado + update aplicado en Lenovo, o texto de venta que lo diga antes de pagar | ❌ Sin mecanismo de sync de BOOT |
| B-12 | BLOCKER | Sin secretos en repo/imagen; passphrase la crea el cliente en primer arranque, nunca pre-provisionada por el vendedor | Secret-scan sobre repo y rootfs extraído + revisión del camino de provisioning (A5/C2) | ⚠️ Revisión de código limpia; falta scan archivado sobre la imagen vendida |

## 6. Gate C — Release, procedencia y actualizaciones

| ID | Nivel | Gate | Evidencia exigida | Hoy |
|---|---|---|---|---|
| C-1 | BLOCKER | Procedencia Tails fijada: ISO verificada por firma OpenPGP con fingerprint pin + SHA-256, commit upstream, avisos de seguridad revisados a fecha de build | Transcripción §3 de `audits/final-audit.md` archivada (A1–A3) | ⚠️ Fetch con pin en código; transcripción completa por archivar |
| C-2 | BLOCKER | Inventario de diferencias vs Tails (cada archivo añadido/modificado) revisado por no-autor | Manifiesto máquina-generado con hashes (A4) | ❌ |
| C-3 | BLOCKER | Artifact vendida = artifact evidenciada: SHA256SUMS firmado cubre ISO **y** `.img` instaladora, metadata con `source_commit` no nulo | Verificación como cliente por no-autor siguiendo `releases/README.md`, transcripción archivada | ❌ Sin firma; la `.img` solo se autentica si su línea va en los sums firmados |
| C-4 | BLOCKER | Canal de actualizaciones firmado y probado, con SLA de parcheo tras release de seguridad de Tails | Update real aplicado en Lenovo + proceso/SLA publicados; si no hay update, la oferta debe vender «medio de una versión» con caducidad | ❌ `updates.py` espera pin de ceremonia; sin canal vivo |
| C-5 | MAYOR | Reproducibilidad tal como se afirme (o claim reducido a lo demostrado) | Dos builds limpias, hashes comparados (H1) | ❌ No afirmable hoy |
| C-6 | MAYOR | SBOM completo de la imagen vendida | SBOM generado de esa imagen, archivado en `releases/` | ⚠️ Tooling y conteos existen; SBOM de la imagen vendida por archivar |

## 7. Gate D — Auditoría, divulgación y claims

| ID | Nivel | Gate | Evidencia exigida | Hoy |
|---|---|---|---|---|
| D-1 | BLOCKER | Auditoría de seguridad externa independiente sobre la imagen vendida, con hallazgos críticos/altos cerrados | Informe firmado por auditor externo (no agentes internos), alcance y fecha; re-test de hallazgos | ❌ Solo auditorías internas; fondo de auditoría sin financiar |
| D-2 | BLOCKER | Proceso de divulgación de vulnerabilidades vivo antes de cobrar | Buzón, clave, plazos y SLA publicados (`SECURITY.md`); prueba de recepción | ❌ G-30 abierta |
| D-3 | BLOCKER | Cada claim público (página, caja, guía, anuncios) mapeado a un gate ✅ de este checklist | Tabla claim→gate→evidencia fechada (I1); claim sin gate se retira | ❌ Sin registro de claims de venta |
| D-4 | BLOCKER | Claims prohibidos ausentes: «stable», «auditado», «10/10», «inhackeable», «anónimo garantizado», «ISO cifrada», «Secure Boot verificado» sin B-1, «sin fugas» sin captura host, valoración monetaria inventada | Revisión de textos de venta contra §4 de `audits/final-audit.md` firmada por no-autor | ⚠️ Docs internas honestas; textos de venta inexistentes |
| D-5 | MAYOR | Modelo de amenazas y no-objetivos en lenguaje del comprador (firmware comprometido, evil-maid sin Secure Boot, coerción, clave olvidada = datos perdidos) | `THREAT_MODEL.md` resumido en guía/página, probado con lector no técnico | ⚠️ Existe el modelo; falta versión comprador probada |

> Nota sobre D-1 y el precio: financiar la auditoría con ventas
> ($5/unidad en el ejemplo de `business-model.md` §4.2) no autoriza
> a vender **antes** de auditar prometiendo seguridad. Si se quiere
> vender para financiarla, la oferta debe decir «experimental sin
> auditoría externa, tu compra financia la auditoría» y aun así
> exige todos los demás BLOCKER. A $125 esa frase es incompatible
> con un posicionamiento premium: o se audita antes, o se baja el
> precio y el claim a beta experimental honesta.

## 8. Gate E — Los $125, desglosados con costes reales

Rellenar con cotizaciones y tiempos reales fechados (plantilla en
`business-model.md` §4.2). La suma debe dar $125 sin inventar
«valor del software»:

| Concepto | USD | Evidencia (cotización / registro) |
|---|---:|---|
| Medio USB de marca (capacidad: ___) | | |
| Grabado + verificación unidad a unidad contra hash firmado | | |
| Empaque, sello de evidencia, guía impresa ES | | |
| Sesión de puesta en marcha incluida (___ h × ___ USD/h) | | |
| Reserva de soporte incluido (___ min esperados × ___ USD/h) | | |
| Reserva garantía/devoluciones incl. destrucción de devueltos (___ %) | | |
| Comisión de pago + impuestos no recuperables | | |
| Fondo de auditoría externa por unidad (saldo publicado) | | |
| Margen antes de fijos | | |
| **Total** | **125.00** | |

| ID | Nivel | Gate | Hoy |
|---|---|---|---|
| E-1 | BLOCKER | Desglose completo con costes incurridos o cotizados; ningún concepto es «valor» abstracto ni MSRP tachado nunca cobrado | ❌ Solo ejemplos ilustrativos a 54 USD |
| E-2 | BLOCKER | La página dice que la descarga es gratuita y qué paga exactamente la USB/sesión/soporte; comparativa honesta incluye «Tails stock gratis es hoy la opción probada» | ❌ Sin página de venta |
| E-3 | BLOCKER | Sensibilidad probada: si el soporte real supera la reserva, el tier se sostiene o se corrige precio/alcance antes de vender (no se recorta verificación) | ❌ Sin datos de soporte reales |
| E-4 | MAYOR | Descuento prensa/ONG/activistas con criterio público y financiación declarada, si se anuncia | ❌ No definido |
| E-5 | BLOCKER | Sin preventas/depósitos mientras el veredicto sea NO-GO; el GO de §11 es anterior al primer cobro, no posterior | ✅ Sin checkout hoy; mantener |

## 9. Gate F — Legal, fiscal y operación

| ID | Nivel | Gate | Evidencia exigida | Hoy |
|---|---|---|---|---|
| F-1 | BLOCKER | Persona/entidad capaz de contratar, alta fiscal, facturación e impuestos por destino | Registro + criterio fiscal escrito (asesoría en México/SAT y destinos) | ❌ |
| F-2 | BLOCKER | GPL: fuente correspondiente y oferta escrita ≥3 años en cada USB, sin restricciones extra; `SOURCE-OFFER.md` sin placeholders y URL viva | Medio de muestra inspeccionado por no-autor | ⚠️ Plantilla existe; sin medio comercial |
| F-3 | BLOCKER | Redistribución comercial de firmware/paquetes por blob (G-29) | Inventario SBOM con licencia por componente + clearance `WHENCE` vs `/usr/lib/firmware` (`licensing.md` §5) | ❌ 25 paquetes firmware enumerados; clearance por blob abierto |
| F-4 | BLOCKER | Marcas: uso nominativo de Tails/Tor sin afiliación implícita; marca Marock propia revisada | Revisión contra `docs/product/brand.md` firmada | ⚠️ Reglas escritas; sin revisión de venta |
| F-5 | BLOCKER | Términos de consumidor publicados antes de pagar: precio total, envío, garantía del medio ≠ software experimental, devoluciones, reposición, destrucción de devueltos (nunca revenderlos) | Términos + aviso de privacidad acordes al flujo real de pago/datos | ❌ |
| F-6 | MAYOR | Criptografía/exportación y legalidad de Tor/puentes por país destino; lista de destinos permitidos | Revisión legal fechada | ❌ |
| F-7 | BLOCKER | Cadena de suministro USB: proveedor confiable, anti-falsificación, sello, hash verificable por el cliente, passphrase creada por el cliente | Procedimiento escrito + lote de muestra verificado unidad a unidad | ❌ |
| F-8 | BLOCKER | Soporte operable al volumen vendido: horario, idioma, alcance, qué no se recupera sin clave, plan si el fundador no está | Página de alcance/SLA realista + piloto §10 con tiempos medidos | ❌ |
| F-9 | MAYOR | Privacidad de la tienda: mínimo de datos, procesador declarado, sin rastreadores ocultos | Aviso acorde al checkout real | ❌ Sin tienda |

## 10. Gate G — Piloto controlado antes de venta abierta

| ID | Nivel | Gate | Evidencia exigida | Hoy |
|---|---|---|---|---|
| G-1 | BLOCKER | Piloto con usuarios reales no-técnicos (mínimo definido antes: p. ej. 5–10) sobre el artifact vendido, en su hardware declarado | Registro por usuario: primer arranque, wizard, Tor, una identidad, un fallo y su resolución; tiempos de soporte | ❌ |
| G-2 | BLOCKER | Cero fallos BLOCKER en el piloto (no arranca, Secure muere, Tor no conecta, datos expuestos); un solo fallo así ⇒ NO-GO y vuelta a §4–§5 | Informe de piloto firmado por no-autor | ❌ |
| G-3 | MAYOR | Guía/manual ejecutado de principio a fin por no-autor sin ayuda del fundador | Walkthrough log (I3) | ❌ |
| G-4 | MAYOR | Plan de retirada: si aparece un P0 tras vender, cómo se avisa, se parchea o se reembolsa | Procedimiento escrito y canal de aviso que no dependa de telemetría | ❌ |

## 11. Firma del GO (rellenar solo con todo en ✅)

| Campo | Valor |
|---|---|
| Artifact aprobado (nombre + SHA-256 + commit + base Tails) | |
| Oferta aprobada (§1) y desglose (§8) fechados | |
| Gates MAYOR aceptados sin cerrar, con justificación y revisión | |
| Auditor final (nombre, independencia, fecha) | |
| Verificador de release/firma (no-autor, fecha) | |
| Caducidad del GO (fecha o release de Tails que lo invalida) | |
| Veredicto | GO / NO-GO |

Un GO caduca con: nueva imagen, nueva base Tails, P0 nuevo, cambio
de precio/oferta, o la fecha escrita arriba — lo primero que ocurra.
Tras caducar, se re-evidencia lo afectado y se firma de nuevo; no
se sigue vendiendo «porque antes era GO».

## 12. Orden mínimo para llegar a GO (sin atajos)

1. Cerrar en hardware la imagen candidata: A-1…A-5, B-5, B-9
   (Lenovo reprovisionada, Tor discriminado y funcionando).
2. Cerrar P0 con evidencia: B-1…B-8, B-12; P1 cerradas o aceptadas.
3. Ceremonia de clave offline, release firmada y verificable,
   canal de updates o caducidad declarada: B-3, C-3, C-4.
4. Procedencia e inventario vs Tails, SBOM: C-1, C-2, C-6.
5. Auditoría externa + divulgación viva: D-1, D-2.
6. Legal/fiscal/GPL/firmware/términos: F-1…F-9.
7. Oferta $125 definida y desglosada con costes reales: §1, §8.
8. Piloto sin fallos BLOCKER: §10. Recién entonces, firma §11 y
   primer cobro.

Saltarse un paso no acelera la venta: convierte el primer cliente
que pague $125 en el auditor que descubra el gate abierto.
