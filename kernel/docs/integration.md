# Integración con Tails sin romper Lenovo
1. Fase A (hoy): kernel upstream firmado + cmdline Secure + sysctl + modprobe.
2. Fase B: build propio desde linux-source Debian 6.12.x, fragmento v2,
   olddefconfig, diff contra config Tails extraído (/proc/config.gz),
   módulos firmados con llave Marock offline, UKI firmado, MOK enrolado.
3. Gates antes de ship: QEMU wizard-full+secure, Lenovo físico Wi-Fi
   (ambas variantes), Vega display, audio, iommu=force soak >=4h RTL8821CE,
   Tor, GUI, suspensión N/A live, benchmark init_on_free en 3700U.
4. No podar drivers: amdgpu Picasso, ath10k, rtw88, xhci, nvme, ahci,
   ideapad_laptop, snd_hda, hid_multitouch, microcode AMD, TPM.
5. Rollback: entrada Normal upstream siempre presente (default GRUB 10s).
