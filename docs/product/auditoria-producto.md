# Marock Linux — Auditoría final de producto (¿se puede vender hoy?)

**Auditor:** agente 30/30, productización. **Fecha:** 2026-12-17.
**Alcance:** claims vs evidencia en `audits/final-audit.md`, `README.md`,
`docs/`, `docs/product/`, `apps/`, `tests/`, `LICENSES/`, `releases/`,
`build/config.env`, `CHANGELOG.md`. No se ejecutó hardware físico ni se
re-auditó código línea por línea; donde la evidencia es un test unitario o
una simulación, se dice.

---

## 1. Veredicto

### 🔴 NO-GO para vender Marock como producto real hoy.

No es un "casi". Hoy Marock es un **prototipo experimental impresionante
para su edad** (nació el 2026-12-16) con una suite de apps real, build en
CI y documentación inusualmente honesta — pero venderlo como producto
implica prometer seguridad, soporte, actualizaciones y responsabilidad
legal que **todavía no existen**. Cobrar dinero hoy por Marock sería, en el
mejor caso, vender una beta etiquetada como producto; en el peor, exponer
a clientes que confían su seguridad a un sistema cuyo propio auditor
interno mantiene **NO-GO** (`audits/final-audit.md`, Gate P sin pasar, y
segunda pasada de auditoría aún no realizada).

Lo que SÍ se puede hacer hoy, sin mentir:

- Distribuirlo **gratis y etiquetado "experimental"**, con los límites
  honestos visibles antes de la descarga (como ya hace el README y el
  copy de landing).
- Aceptar **donaciones** o vender **soporte/consultoría** dejando claro
  que el software es experimental y sin garantía.
- Vender **hardware** (USB grabado) solo como medio físico + servicio de
  grabado, nunca como "dispositivo de seguridad garantizada", y con el
  aviso experimental en el empaque.

Lo que NO se puede hacer hoy: cobrar por "Marock Linux" como sistema de
privacidad/extrema seguridad listo para uso real, con cualquier claim de
los de la §5.

---

## 2. Claims vs evidencia

| Claim (README / landing / diseño) | Evidencia real hoy | Estado |
|---|---|---|
| Derivado de Tails 7.19.1 verificado (SHA-256 + OpenPGP, pins) | `build/config.env` con pins; fetch-verify en CI; run #12 verde con artefacto | ✅ Probado |
| Normal Mode = Tails upstream, Tor intacto | Diseño + boot físico 0.1.0 en Lenovo (Greeter, Wi-Fi, audio, 2026-12-17) | ✅ Parcial (solo 0.1.0, sin captura de tráfico) |
| Secure Mode: BOOT LUKS2 + SYSTEM LUKS2, una clave, wizard TTY | QEMU/OVMF end-to-end 2026-12-17; **nunca en la Lenovo física** | ⚠️ Simulado, no físico |
| dm-verity + manifiesto firmado + anti-rollback | Diseñado y unit-tested; **no impuesto** en la ruta Secure (README lo admite) | ❌ No activo |
| Secure Boot | Solo con MOK enrolada; pipeline probado con claves dummy; sin enrolamiento real | ❌ No reclamable |
| Firewall TOP default-deny + Anti-Chupón | Reglas nftables + tests; `nft -c` real bloqueado en VM; sin captura host-side de fugas (gate D2) | ⚠️ Sin validar en red real |
| Suite GNOME (12 apps, daemon 62 acciones) | Código + 156 tests de apps en CI; GUIs **nunca vistas corriendo** (VM sin Gtk/display) | ⚠️ Sin prueba visual/física |
| Persistencia cifrada propia (reemplaza la de Tails) | Backend + tests con runner mockeado; presets de Tails no replicados | ⚠️ Sin hardware real |
| Tor 3D, relays manual/random, anti-ISP, perfiles, anti-Stingray, killswitch + log cifrado | Código + tests unitarios; heurísticas anti-Stingray sin campo real; bridges dependen de la Welcome Screen | ⚠️ Sin campo real |
| Bluetooth off al boot, kill cámara/mic/GPS | Código + tests; sin verificación en sesión GNOME real | ⚠️ Sin físico |
| Reproducible | Remaster determinista local x2/x3; hash CI vs local **sin comparar** (cross-host abierto) | ⚠️ Parcial |
| Releases firmadas | **No existe clave de firma Marock**; SHA256SUMS sin firmar (`docs/product/release-engineering.md`) | ❌ Ausente |
| Actualizaciones | Diseño (imagen completa, A/B ideal); IUK de Tails no aplica al remaster; sin canal de update Marock funcionando | ❌ Ausente |
| Soporte / garantía / precio / checkout | `landing-copy.md`: "sin precio definido, no hay checkout activo, sin garantía, sin soporte garantizado" | ❌ Ausente |
| Versión coherente | `config.env` dice 0.1.0-prototype, instalador hardcodea 0.2.0-experimental, apps sin versión | ❌ Inconsistente |

Conclusión de la tabla: la **ingeniería va muy por delante del producto**.
Casi todo lo vendible está en estado "código + tests unitarios", y casi
nada en estado "probado en el mundo real con un usuario que no es el
autor".

---

## 3. Puertas GO/NO-GO para vender (todas deben pasar)

### 3.1 Seguridad (bloqueantes)

- [ ] **Segunda pasada del auditor final** sobre el sistema integrado,
  con cada criterio de `audits/final-audit.md` §2 en PASS con evidencia
  (hoy: fase 1, criterios; veredicto NO-GO vigente).
- [ ] **dm-verity + manifiesto firmado impuestos** en la ruta Secure, con
  tests de tamper (bit-flip en squashfs/ESP/manifiesto → boot aborta).
- [ ] **Clave de firma de releases** generada offline por Mario, pública
  publicada en ≥2 canales, SHA256SUMS firmado, procedimiento de
  rotación/revocación escrito. Hoy un atacante que reemplace la descarga
  reemplaza también los hashes.
- [ ] **Secure Boot real**: UKI firmado + MOK enrolada y probada en la
  Lenovo, o renuncia explícita y permanente al claim en todo el material
  comercial. Sin esto, el evil-maid captura la passphrase (FA-01).
- [ ] **Pruebas negativas físicas**: passphrase incorrecta, edición de
  cmdline/GRUB, tamper de ESP, downgrade a Normal Mode sin exponer datos.
- [ ] **Captura de fugas host-side** (D2): DNS/IPv6/LAN/pre-Tor medidos
  fuera del guest, no afirmados desde dentro.
- [ ] **Secret scan + SBOM** sobre repo e imagen extraída (A5/A6);
  inventario diff completo vs upstream (A4).
- [ ] **Auditoría externa** (aunque sea pequeña y pagada a un tercero) o,
  como mínimo, revisión de un humano que no sea el autor ni sus agentes.
  Vender seguridad auditada solo por el vendedor es el patrón que el
  propio proyecto dice combatir.

### 3.2 QA física (bloqueantes)

- [ ] **Provisioning + Secure boot en la Lenovo real** (el gate más
  grande hoy), con la hoja `docs/prueba-apps-0.3.0.md` ejecutada y
  fotografiada paso a paso.
- [ ] **Sesión GNOME real**: las 12 apps abiertas, wallpaper ML visible,
  toggles funcionando, Bluetooth off al boot verificado. Hoy ninguna GUI
  se ha visto corriendo.
- [ ] **Soak test Wi-Fi** ≥4 h (riesgo RTL8821CE), suspend/resume,
  audio/cámara, ambas variantes de Wi-Fi identificadas.
- [ ] **Matriz de hardware honesta** publicada: qué máquinas están
  probadas (hoy: una, parcialmente) vs "probablemente funciona".
- [ ] **Usuario no-autor** instala desde cero solo con la documentación,
  cronometrado, sin ayuda (gate I3). Si Mario tiene que explicar, el
  producto no está listo.

### 3.3 Actualizaciones (bloqueante)

- [ ] **Canal de actualización firmado y anti-rollback** funcionando, o
  procedimiento de reinstalación completa probado que preserve
  persistencia. Un producto de seguridad sin updates es un producto que
  caduca el día que Tails publique el siguiente parche (7.19.1 llegó sin
  avisar; el siguiente también).
- [ ] **Política de soporte de versiones**: cuánto tiempo se mantiene cada
  release, cadencia de rebase sobre Tails, qué pasa si el usuario no
  actualiza.
- [ ] **Versionado único** (una sola fuente de verdad; hoy tres versiones
  conviven) y changelog por release firmado.

### 3.4 Legal (bloqueantes)

- [ ] **Licencias**: Marock es GPL-3.0-or-later y deriva de Tails/Debian.
  Se puede cobrar por distribución/soporte/hardware, **no** se puede
  cerrar el código ni impedir redistribución. La oferta de código fuente
  (`LICENSES/SOURCE-OFFER.md`) es plantilla sin completar: hay que
  completarla y cumplirla en cada venta (3 años).
- [ ] **Marca**: "Tails" es marca de The Tor Project; uso nominativo
  ("basado en Tails") sí, implicar respaldo/afiliación no. Revisar que
  ningún material comercial sugiera aval de Tails/Tor. Registrar marca
  Marock si se va a vender en serio.
- [ ] **Entidad y fiscal**: quién vende (persona/empresa), facturación,
  impuestos, términos de venta, política de devolución. Hoy no existe
  nada de esto; el copy dice "no hay venta oficial activa".
- [ ] **Responsabilidad**: vender una herramienta de privacidad a gente
  en riesgo (periodistas, activistas) con un fallo puede causar daño
  real y responsabilidad legal/reputacional. Términos con limitación de
  responsabilidad redactados por abogado, no por agentes.
- [ ] **Exportación/criptografía**: según país de venta, distribuir
  cifrado fuerte puede requerir avisos/registros. Verificar antes de
  vender fuera de México.
- [ ] **Privacidad del negocio**: si se cobra, el procesador de pagos
  sabrá quién compró un producto de privacidad. Eso debe decirse y, si
  se promete anonimato al comprar, hay que ofrecer vía que lo cumpla.

### 3.5 Soporte y operación (bloqueantes para cobrar)

- [ ] Canal de soporte con tiempos de respuesta definidos y alguien que
  responda que no sea "el fundador cuando pueda".
- [ ] Proceso de divulgación de vulnerabilidades (SECURITY.md existe;
  falta buzón, SLA de parcheo y política de aviso a clientes).
- [ ] Recuperación: qué pasa cuando un cliente olvida la única clave
  (respuesta honesta: datos perdidos) — dicho **antes** de cobrar, con
  flujo de recovery slot ofrecido en el wizard.
- [ ] Infraestructura de descarga con integridad verificable por el
  cliente sin conocimientos (firma + instrucciones probadas por no-autor).

### 3.6 Branding y ventas (necesarios, no suficientes)

- [ ] Nombre/modo/apps consistentes en boot, docs y tienda
  (`docs/product/brand.md` ya marca inconsistencias ISO vs instalador).
- [ ] Landing con límites honestos alcanzables desde la página de venta
  (el copy ya lo exige; hay que cumplirlo en la página real).
- [ ] Precio y modelo definidos: ¿software gratis + soporte pagado?
  ¿USB pre-grabado? ¿suscripción de updates? Cada modelo cambia las
  obligaciones de las §3.3–3.5.

---

## 4. Lo que sí es vendible hoy (sin mentir)

1. **Descarga gratuita experimental** con avisos claros. ✅ Ya ocurre.
2. **Donaciones** al proyecto. ✅
3. **Soporte/consultoría por hora** sobre el experimental, con contrato
   que diga experimental/sin garantía. ⚠️ Con términos escritos.
4. **USB físico pre-grabado** cobrado como hardware + grabado, con aviso
   experimental en empaque y página. ⚠️ Con términos y devolución.
5. **Acceso anticipado / beta privada pagada** etiquetada como beta, con
   expectativas escritas y precio de beta. ⚠️ Solo si el comprador firma
   que entiende que es experimental y NO-GO de auditoría.

Nada de lo anterior permite usar los claims de la §5.

---

## 5. Claims de marketing prohibidos hoy

Además de los de `audits/final-audit.md` §4 (que siguen vigentes), para
venta quedan prohibidos hasta tener la evidencia citada:

| Claim prohibido | Por qué |
|---|---|
| "Producto listo / stable / v1.0" | Gate P NO-GO; sin QA física Secure |
| "Privacidad extrema garantizada", "nivel enterprise/militar", "inhackeable", "anónimo" como absoluto | Absolutos sin auditoría externa ni captura de fugas |
| "Más seguro/anónimo que Tails" | Sin diff inventory completo ni leak tests; los cambios pueden distinguir al usuario (relays manuales, perfiles) |
| "Arranque verificado / Secure Boot" sin calificador | MOK no enrolada; ESP en claro = evil-maid abierto |
| "Anti-Stingray" como detección de IMSI catchers | La laptop no detecta Stingrays celulares; es anti evil-twin Wi-Fi + kill WWAN. Venderlo como anti-Stingray celular sería engañoso |
| "Protección ante tu ISP" como garantía | Bridges ocultan uso de Tor sin garantía; dependen de configuración previa |
| "Killswitch/Duress te protegen" como promesa | App-level, sin prueba física; duress mal usado destruye datos del propio cliente |
| "Actualizaciones automáticas/firmadas" | No existe canal de update Marock |
| "Soporte incluido / garantía" | No existe operación de soporte |
| "Compatible con tu PC" (genérico) | Una sola máquina objetivo, parcialmente probada |
| "Auditado / verificado independientemente" | Solo criterios de auditoría publicados; segunda pasada pendiente |
| "ISO cifrada" | Falso por construcción; el cifrado vive en el USB instalado |
| Cualquier cifra de rendimiento/seguridad sin método | Incomprobable |

**Wording permitido hoy:** "Experimental, derivado de Tails 7.19.1,
arranque cifrado LUKS2 probado en QEMU, suite de apps en pruebas, límites
honestos aquí, auditoría final pendiente, sin garantía."

---

## 6. Roadmap priorizado a v1.0 vendible

### Fase 0 — Cerrar el experimental (días)
1. CI verde con la suite de apps + artefacto descargable (en curso).
2. Workflow actualizado por Mario (trigger `apps/**`).
3. Versión única 0.3.0-experimental en config, instalador, tag y notas.
4. Prueba física completa en la Lenovo con hoja de prueba y fotos.

### Fase 1 — Evidencia de seguridad (semanas)
5. dm-verity + manifiesto firmado impuestos + tests de tamper.
6. Clave de firma offline + releases firmadas + verificación por no-autor.
7. MOK/Secure Boot probado en la Lenovo o renuncia escrita al claim.
8. Captura de fugas host-side; secret scan; SBOM; diff inventory.
9. Segunda pasada del auditor final con PASS/FAIL por criterio.

### Fase 2 — Producto usable por extraños (semanas)
10. Canal de actualización firmado o reinstalación que preserve datos,
    probado de extremo a extremo.
11. Instalación por usuario no-autor solo con docs; corregir fricción.
12. Matriz de hardware publicada; soak tests; recuperación ensayada.
13. Auditoría externa acotada (daemon + boot chain) y correcciones.

### Fase 3 — Negocio (antes de cobrar)
14. Entidad, términos, devoluciones, limitación de responsabilidad,
    oferta de código GPL completada, revisión de marca.
15. Modelo de ingreso elegido y página de venta con límites honestos.
16. Soporte con SLA, divulgación de vulnerabilidades con buzón y plazos.
17. Beta pagada cerrada (opcional) → v1.0 solo cuando las puertas de la
    §3 estén todas en verde con evidencia enlazada.

**Regla de salida:** v1.0 se anuncia cuando un extraño puede descargar,
verificar firma, instalar, actualizar y pedir soporte sin que Mario tenga
que intervenir, y cuando cada claim de la página de venta apunta a una
evidencia. Antes de eso, es un experimental excelente — y venderlo como
otra cosa destruiría justo el activo que lo diferencia: que Marock dice
la verdad sobre lo que hace.

---

## 7. Resumen para Mario

Marock no es "un fork cualquiera de Tails": el arranque cifrado, la suite
de apps, el daemon con allowlist, el anti-Stingray honesto y la
documentación de límites son trabajo real y diferenciador. Pero un
producto real no es solo código que funciona en QEMU: es firma,
actualizaciones, QA física, soporte, legal y claims que resisten un
auditor hostil. Hoy falta casi todo eso segundo. La ruta de arriba es
corta en fases y larga en evidencia; seguirla convierte el experimental
en vendible sin traicionar la regla del proyecto: **la seguridad es
verificación, y la verificación todavía está pendiente.**
