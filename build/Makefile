# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock Linux build infrastructure (Agent 04).
# Run from repo root:  make -C build <target>
# DRY_RUN=1 make -C build remaster   -> prints plan, builds nothing.

SHELL := /bin/bash
SCRIPTS := scripts
DRY := $(if $(DRY_RUN),--dry-run,)

.PHONY: help fetch remaster remaster-overlay repro repro-overlay inspect shellcheck clean-out installer-test

help:
	@echo "Targets:"
	@echo "  fetch            download + verify official Tails ISO into ../.cache/"
	@echo "  remaster         build Marock prototype ISO into out/"
	@echo "  remaster-overlay remaster + EXPERIMENTAL initramfs overlay append"
	@echo "  repro            build twice, require bit-identical ISOs"
	@echo "  repro-overlay    repro check with the overlay variant"
	@echo "  inspect          show boot info + /marock tree of built ISO"
	@echo "  shellcheck       lint all build shell scripts"
	@echo "  clean-out        delete build/out contents (cache is kept)"
	@echo "Add DRY_RUN=1 to preview fetch/remaster/repro/inspect."

fetch:
	$(SCRIPTS)/fetch-verify.sh $(DRY)

remaster:
	$(SCRIPTS)/remaster.sh $(DRY) --force

remaster-overlay:
	$(SCRIPTS)/remaster.sh $(DRY) --force --append-initramfs-overlay

repro:
	$(SCRIPTS)/verify-reproducible.sh $(DRY)

repro-overlay:
	$(SCRIPTS)/verify-reproducible.sh $(DRY) --append-initramfs-overlay

inspect:
	$(SCRIPTS)/inspect-iso.sh $(DRY)

shellcheck:
	shellcheck ./*.sh $(SCRIPTS)/*.sh installer/*.sh
	python3 -m py_compile $(SCRIPTS)/*.py installer/*.py
	@echo "shellcheck + py_compile OK"

installer-test:
	installer/provision-installed-usb.sh --dry-run
	installer/marock-first-boot-wizard.sh --dry-run

clean-out:
	rm -rf out/.staging out/*.iso out/*.iso.sha256 out/*.iso.build.json out/xorriso.log
	@echo "build/out cleaned (.cache kept; delete it manually if you mean it)"
