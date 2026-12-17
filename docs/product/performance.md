# Marock Linux — Rendimiento y arranque

Auditoría 19/30 (productización), 2026-12-17. Mediciones locales en la VM
de build (Ubuntu 24.04, Python 3.12, sin KVM) **con otros agentes en
paralelo**, así que los tiempos son cota superior pesimista; en la Lenovo
L340-15API hay que re-medir con `systemd-analyze blame` y cronómetro de
arranque antes de publicar cifras de producto.

## Presupuesto de producto (objetivo)

| Métrica | Objetivo | Estado |
|---|---|---|
| Sobrecoste de arranque vs Tails stock | ≤ 3 s | ⚠️ ~2,4 s solo el hook de apps (ver abajo) |
| Tamaño añadido a la imagen | ≤ 2 MB | ✅ ~0,56 MB de árbol apps |
| GUI: clic → ventana | ≤ 1 s | ⚠️ sin medir en GNOME real |
| CPU en reposo de guardias | ~0 % | ✅ polling con backoff |
| RAM residente extra | ≤ 150 MB | ⚠️ sin medir en hardware |

## Medido

### Árbol de apps e imagen
- `apps/rootfs`: **57 archivos, 557.563 B** (sin `__pycache__`, que el
  build purga). Lo más grande: `marock-agentd` 48 KB, `torctl.py` 45 KB,
  wallpaper ML 57 KB, GUIs 12–34 KB cada una.
- Overlay initrd con apps: ~643 KB (medido en la integración).
- ISO/img de `build/out` son anteriores a las apps (1,8 GB / 2,8 GB,
  dominados por Tails); el sobrecoste Marock es <0,05 % del tamaño.
  La imagen no crece de forma apreciable: no es un problema de producto.

### Hook init-bottom `0060-marock-apps` — el coste real de arranque
Simulación local (copia a rootmnt simulado con usrmerge, 5 corridas):
**mediana 2,4 s** para 70 archivos / 845 KB (con pycache incluido).
El coste no es el tamaño: es el copiado recursivo en shell, que lanza
`cp`+`stat`+`chmod` por archivo/directorio (~200+ procesos). En tmpfs
de la Lenovo será parecido o algo menor, pero es el mayor sobrecoste
de arranque de Marock y hay que bajarlo de 1 s.

Optimización recomendada (fuera de mi alcance de edición; para el
integrador de build): pre-fusionar en staging el árbol a rutas
usrmerge (`lib/`→`usr/lib/` etc.) y copiar con un solo
`tar -cf - . | tar -xf - -C rootmnt` o `cp -a` único. Estimado: <0,2 s.
Alternativa: montar el árbol como overlayfs lowerdir en vez de copiar.

El hook además corre `chroot dconf update` (necesario para wallpaper/
defaults en el primer login) — coste no medido aquí (sin dconf en la
simulación); medir en hardware. `ldconfig` solo si hay `.so` (no hay).

### Guardias (polling)
- `marock-killswitch-guard`: 5 s armado (pgrep + control port Tor),
  **30 s en reposo** (antes 15 s; cambiado en esta auditoría: en
  reposo solo re-lee un JSON, 15 s era gasto sin beneficio), backoff
  exponencial hasta 60 s con deduplicación de errores.
- `marock-stingray-guard`: **60 s** (antes 30 s; cambiado: cada ciclo
  hace escaneo Wi-Fi completo vía nmcli, que despierta la radio y
  gasta batería; 60 s sigue detectando un evil-twin en ≤1 min).
  Backoff hasta 300 s.
- `marock-tor-rotate`: timer systemd 1 min, solo actúa si venció el
  intervalo configurado; desactivado por defecto. Coste despreciable.
- Servicios oneshot de boot (firewall, antichupón, bluetooth-off,
  tor-hardening): nft/sed/rfkill, milisegundos. Sin coste apreciable.

### Daemon y GUIs (imports)
- `marock-agentd` importa los módulos de forma defensiva/diferida; no
  carga Gtk. Arranque dominado por el intérprete Python.
- GUIs: Gtk se importa de forma diferida dentro de la función de
  arranque (verificado en `marock-control`), así `--help` y la lógica
  pura no pagan Gtk. `--help` medido en VM cargada: 166–491 ms por app
  (incluye arranque de Python; cota superior).
- Import de módulos backend en proceso frío: 144–356 ms medidos con la
  VM saturada por agentes en paralelo; en frío realista debería ser
  <100 ms. No publicar sin re-medir en hardware.
- Precompilar bytecode en la imagen (`.pyc` en el overlay) recortaría
  el primer import de cada GUI/daemon; hoy el build purga pycache por
  determinismo. Si se hace, generar con `SOURCE_DATE_EPOCH` y la misma
  versión de Python que Tails, o no compensa el riesgo.

## Riesgos / notas
- Durante la medición, `persistence.py` tenía un `IndentationError`
  transitorio (otro agente editando en paralelo; luego compiló OK) y
  `tests.apps.test_stingray`/`test_killswitch` fallaban 3+1 por cambios
  de semántica en curso de otros agentes (severidades evil-twin,
  `*_unconfirmed`, fixture de log), no por los intervalos de esta
  auditoría. Verificar suite completa en verde antes de cerrar release.
- Sin KVM no hay tiempos de boot QEMU representativos; la evidencia de
  arranque sigue pendiente de la Lenovo (gate del auditor final).
- El escaneo Wi-Fi periódico del anti-stingray es también una señal
  de radio: 60 s + MAC aleatoria de escaneo (ya configurada) es el
  equilibrio actual; documentarlo en el manual.

## Cambios aplicados en esta auditoría
1. `marock-stingray-guard`: INTERVAL 30 s → 60 s.
2. `marock-killswitch-guard`: POLL_IDLE 15 s → 30 s.
Ambos compilan (`py_compile` OK); sin tests que fijen los valores.
