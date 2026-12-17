#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Marock Linux automated test harness (Agent 27).

Subcommands:
  shellcheck  Run shellcheck over every shell script in the repo.
  dry-run     Run `--dry-run` on scripts that explicitly support it.
  qemu-boot   Boot an ISO under QEMU + OVMF (UEFI), capture serial output
              and a framebuffer screenshot, report pass/fail.
  all         shellcheck + dry-run (+ qemu-boot when --iso is given).

Exit codes: 0 = pass (or skip without --strict), 1 = fail,
            2 = usage / environment error.
Every subcommand can emit a machine-readable JSON report with --json PATH
(or --json - for stdout). No network is ever attached to the VM
(`-nic none`): a boot test must not leak traffic or depend on it.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_DEFAULT = Path(__file__).resolve().parents[2]
SHELL_SUFFIXES = {".sh", ".bash"}
SHELL_SHEBANG = re.compile(r"^#!.*\b(?:ba|da|z|k)?sh\b")
SKIP_DIRS = {".git", "__pycache__", "node_modules"}
OVMF_CODE_CANDIDATES = [
    "/usr/share/OVMF/OVMF_CODE_4M.fd",
    "/usr/share/OVMF/OVMF_CODE.fd",
    "/usr/share/ovmf/OVMF.fd",
    "/usr/share/qemu/OVMF.fd",
]
OVMF_VARS_CANDIDATES = [
    "/usr/share/OVMF/OVMF_VARS_4M.fd",
    "/usr/share/OVMF/OVMF_VARS.fd",
]


def result(name: str, status: str, detail: str = "", **extra) -> dict:
    r = {"test": name, "status": status, "detail": detail}
    r.update(extra)
    return r


def discover_shell_scripts(repo: Path) -> list[Path]:
    found: list[Path] = []
    for path in sorted(repo.rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(repo).parts):
            continue
        if not path.is_file() or path.is_symlink():
            continue
        if path.suffix in SHELL_SUFFIXES:
            found.append(path)
            continue
        try:
            with path.open("rb") as fh:
                first = fh.readline(256).decode("utf-8", "replace")
        except OSError:
            continue
        if SHELL_SHEBANG.match(first):
            found.append(path)
    return found


# ---------------------------------------------------------------- shellcheck
def run_shellcheck(repo: Path, severity: str = "warning") -> dict:
    if shutil.which("shellcheck") is None:
        return result("shellcheck", "error", "shellcheck not found in PATH")
    scripts = discover_shell_scripts(repo)
    if not scripts:
        return result("shellcheck", "skip", "no shell scripts found in repo",
                      scripts=[])
    rel = [str(p.relative_to(repo)) for p in scripts]
    proc = subprocess.run(
        ["shellcheck", "--format=json", f"--severity={severity}", "--",
         *[str(p) for p in scripts]],
        capture_output=True, text=True, timeout=300,
    )
    try:
        findings = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError:
        findings = []
    for f in findings:  # make paths repo-relative in the report
        try:
            f["file"] = str(Path(f["file"]).relative_to(repo))
        except (KeyError, ValueError):
            pass
    status = "pass" if proc.returncode == 0 and not findings else "fail"
    return result(
        "shellcheck", status,
        f"{len(scripts)} script(s), {len(findings)} finding(s) "
        f"at severity>={severity}",
        scripts=rel, findings=findings,
    )


# ------------------------------------------------------------------- dry-run
def load_dry_run_manifest(repo: Path) -> dict:
    """Optional tests/harness/dry-run-manifest.json:
    {"scripts": {"path/in/repo.sh": {"argv": ["--dry-run", "--out", "{tmp}/x"]}
                                  or {"skip": "reason"}}}
    {tmp} = fresh temp dir (also cwd/HOME), {repo} = repo root.
    Owners of scripts needing arguments add their argv here instead of
    the harness guessing (and possibly running something destructive).
    """
    path = repo / "tests" / "harness" / "dry-run-manifest.json"
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text()).get("scripts", {})
    except (json.JSONDecodeError, AttributeError):
        return {}


def run_dry_runs(repo: Path, timeout: int = 30) -> dict:
    """Run `--dry-run` only on scripts that literally mention the flag,
    or with the exact argv their owner put in the dry-run manifest.

    Safety: cwd and HOME are a fresh temp dir, stdin is closed, a hard
    timeout applies. This cannot prove a script honours --dry-run; it only
    proves it exits 0 when asked. Scripts without the flag and without a
    manifest entry are skipped, never executed.
    """
    manifest = load_dry_run_manifest(repo)
    scripts = discover_shell_scripts(repo)
    eligible, skipped, runs = [], [], []
    for p in scripts:
        rel = str(p.relative_to(repo))
        entry = manifest.get(rel, {})
        if entry.get("skip"):
            skipped.append({"script": rel, "reason": entry["skip"]})
            continue
        try:
            text = p.read_text(errors="replace")
        except OSError:
            text = ""
        if "--dry-run" in text or entry.get("argv"):
            eligible.append(p)
        else:
            skipped.append({"script": rel,
                            "reason": "no --dry-run support declared"})
    if not eligible:
        return result("dry-run", "skip",
                      "no script declares --dry-run support",
                      skipped=skipped)
    with tempfile.TemporaryDirectory(prefix="marock-dryrun-") as tmp:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "HOME": tmp, "MAROCK_DRY_RUN": "1", "LC_ALL": "C"}
        for p in eligible:
            rel = str(p.relative_to(repo))
            argv = manifest.get(rel, {}).get("argv", ["--dry-run"])
            argv = [a.replace("{tmp}", tmp).replace("{repo}", str(repo))
                    for a in argv]
            started = time.monotonic()
            try:
                proc = subprocess.run(
                    ["bash", str(p), *argv], cwd=tmp, env=env,
                    stdin=subprocess.DEVNULL, capture_output=True,
                    text=True, timeout=timeout)
                runs.append({
                    "script": rel, "exit_code": proc.returncode,
                    "seconds": round(time.monotonic() - started, 3),
                    "stdout_tail": proc.stdout[-2000:],
                    "stderr_tail": proc.stderr[-2000:],
                    "status": "pass" if proc.returncode == 0 else "fail",
                })
            except subprocess.TimeoutExpired as exc:
                runs.append({
                    "script": rel, "exit_code": None,
                    "seconds": round(time.monotonic() - started, 3),
                    "stdout_tail": (exc.stdout or b"")[-2000:].decode(
                        "utf-8", "replace") if isinstance(exc.stdout, bytes)
                    else (exc.stdout or "")[-2000:],
                    "stderr_tail": f"TIMEOUT after {timeout}s",
                    "status": "fail",
                })
    failed = [r["script"] for r in runs if r["status"] == "fail"]
    return result("dry-run", "fail" if failed else "pass",
                  f"{len(runs)} dry-run(s), {len(failed)} failed, "
                  f"{len(skipped)} skipped",
                  runs=runs, skipped=skipped)


# ----------------------------------------------------------------- qemu-boot
def find_ovmf() -> tuple[Path | None, Path | None]:
    code = next((Path(p) for p in OVMF_CODE_CANDIDATES if Path(p).exists()),
                None)
    # VARS template must pair with the CODE size family when possible.
    vars_ = next((Path(p) for p in OVMF_VARS_CANDIDATES if Path(p).exists()),
                 None)
    if code and "4M" in code.name and vars_ and "4M" not in vars_.name:
        vars_ = None
    return code, vars_


def analyse_ppm(path: Path) -> dict:
    """Parse a binary PPM (QEMU screendump) and summarise its content."""
    data = path.read_bytes()
    tokens, idx = [], 0
    while len(tokens) < 4:  # magic, width, height, maxval (allow comments)
        while idx < len(data) and chr(data[idx]) in " \t\r\n":
            idx += 1
        if idx < len(data) and data[idx:idx + 1] == b"#":
            while idx < len(data) and data[idx:idx + 1] != b"\n":
                idx += 1
            continue
        start = idx
        while idx < len(data) and chr(data[idx]) not in " \t\r\n":
            idx += 1
        tokens.append(data[start:idx].decode())
    idx += 1  # single whitespace after maxval
    if tokens[0] != "P6":
        raise ValueError(f"not a P6 PPM: {tokens[0]!r}")
    width, height = int(tokens[1]), int(tokens[2])
    pixels = data[idx:idx + width * height * 3]
    colours, nonblack = set(), 0
    step = 3 * 7  # sample every 7th pixel: plenty for a blank-screen check
    sampled = 0
    for i in range(0, len(pixels) - 2, step):
        rgb = pixels[i:i + 3]
        colours.add(rgb)
        sampled += 1
        if rgb != b"\x00\x00\x00":
            nonblack += 1
    return {"width": width, "height": height,
            "unique_colours_sampled": len(colours),
            "nonblack_fraction_sampled": round(nonblack / sampled, 4)
            if sampled else 0.0}


def _monitor_command(sock_path: Path, command: str) -> None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(str(sock_path))
        s.recv(4096)  # banner / prompt
        s.sendall((command + "\n").encode())
        time.sleep(0.5)


def run_qemu_boot(iso: Path, timeout: int = 120, memory_mb: int = 2048,
                  expect: str | None = None, fail_on: str | None = None,
                  require_display: bool = False,
                  keep_artifacts: Path | None = None,
                  secure_boot: bool = False) -> dict:
    """Boot `iso` via UEFI. PASS criteria (all that apply must hold):
    QEMU does not exit early with an error before `timeout`;
    `--expect` regex appears in serial/QEMU output (if given);
    `--fail-on` regex does not appear (if given);
    framebuffer is non-blank (only with --require-display).
    Without --expect/--require-display, PASS means only "firmware kept
    running the guest for the full window" — weak evidence, stated as such.
    """
    if shutil.which("qemu-system-x86_64") is None:
        return result("qemu-boot", "error", "qemu-system-x86_64 not in PATH")
    if not iso.is_file():
        return result("qemu-boot", "error", f"ISO not found: {iso}")
    code, vars_template = find_ovmf()
    if code is None:
        return result("qemu-boot", "error", "no OVMF firmware found")
    if secure_boot:
        sb = Path("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd")
        if sb.exists():
            code = sb
        else:
            return result("qemu-boot", "error",
                          "Secure Boot OVMF variant not found")

    workdir = keep_artifacts or Path(tempfile.mkdtemp(prefix="marock-qemu-"))
    workdir.mkdir(parents=True, exist_ok=True)
    serial_log = workdir / "serial.log"
    shot = workdir / "screendump.ppm"
    monitor_sock = workdir / "monitor.sock"
    accel = "kvm" if Path("/dev/kvm").exists() and os.access(
        "/dev/kvm", os.R_OK | os.W_OK) else "tcg"

    cmd = ["qemu-system-x86_64",
           "-machine", f"q35,accel={accel}",
           "-cpu", "host" if accel == "kvm" else "qemu64",
           "-m", str(memory_mb), "-smp", "2",
           "-drive", f"if=pflash,format=raw,readonly=on,file={code}"]
    if vars_template is not None:
        vars_copy = workdir / "OVMF_VARS.fd"
        shutil.copyfile(vars_template, vars_copy)
        cmd += ["-drive", f"if=pflash,format=raw,file={vars_copy}"]
    cmd += ["-drive", f"file={iso.resolve()},format=raw,if=ide,index=2,"
                      "media=cdrom,readonly=on",
            "-boot", "order=d", "-display", "none", "-vga", "std",
            "-serial", f"file:{serial_log}",
            "-monitor", f"unix:{monitor_sock},server,nowait",
            "-nic", "none", "-no-reboot"]

    started = time.monotonic()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    screenshot_info, shot_error = None, None
    shot_at = max(1.0, timeout - 3.0)
    early_exit = None
    while True:
        elapsed = time.monotonic() - started
        if proc.poll() is not None:
            early_exit = proc.returncode
            break
        if elapsed >= timeout:
            break
        if screenshot_info is None and shot_error is None \
                and elapsed >= shot_at:
            try:
                _monitor_command(monitor_sock, f"screendump {shot}")
                time.sleep(1.0)
                screenshot_info = analyse_ppm(shot)
            except Exception as exc:  # screenshot is evidence, not fatal
                shot_error = f"{type(exc).__name__}: {exc}"
        time.sleep(0.25)

    if proc.poll() is None:
        try:
            _monitor_command(monitor_sock, "quit")
            proc.wait(timeout=10)
        except Exception:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    qemu_output = proc.stdout.read() if proc.stdout else ""
    if proc.stdout:
        proc.stdout.close()
    serial_text = serial_log.read_text(errors="replace") \
        if serial_log.exists() else ""
    combined = serial_text + "\n" + qemu_output
    ran_seconds = round(time.monotonic() - started, 2)

    reasons, failures = [], []
    if early_exit is not None:
        if early_exit == 0:
            reasons.append("guest exited cleanly before timeout "
                           "(shutdown/reboot trap)")
        else:
            failures.append(f"QEMU exited early with code {early_exit}")
    else:
        reasons.append(f"guest still running at {timeout}s timeout")
    if expect:
        if re.search(expect, combined):
            reasons.append(f"--expect /{expect}/ matched")
        else:
            failures.append(f"--expect /{expect}/ NOT found in output")
    if fail_on and re.search(fail_on, combined):
        failures.append(f"--fail-on /{fail_on}/ matched")
    if require_display:
        if screenshot_info and screenshot_info["nonblack_fraction_sampled"] > 0.001 \
                and screenshot_info["unique_colours_sampled"] > 1:
            reasons.append("framebuffer non-blank")
        else:
            failures.append(f"framebuffer blank/unavailable ({shot_error})")
    elif screenshot_info:
        reasons.append(f"framebuffer captured: {screenshot_info}")

    return result(
        "qemu-boot", "fail" if failures else "pass",
        "; ".join(failures or reasons),
        iso=str(iso), iso_bytes=iso.stat().st_size, accel=accel,
        ovmf_code=str(code), secure_boot_firmware=secure_boot,
        timeout_s=timeout, ran_seconds=ran_seconds,
        early_exit_code=early_exit,
        serial_tail=serial_text[-4000:], qemu_output_tail=qemu_output[-4000:],
        screenshot=screenshot_info, screenshot_error=shot_error,
        artifacts_dir=str(workdir) if keep_artifacts else None,
        command=cmd,
    )


# ----------------------------------------------------------------------- CLI
def emit(results: list[dict], json_path: str | None, strict: bool) -> int:
    for r in results:
        print(f"[{r['status'].upper():5}] {r['test']}: {r['detail']}")
    if json_path:
        payload = json.dumps({"results": results}, indent=2)
        if json_path == "-":
            print(payload)
        else:
            Path(json_path).write_text(payload + "\n")
            print(f"JSON report: {json_path}")
    if any(r["status"] in ("fail", "error") for r in results):
        return 1 if any(r["status"] == "fail" for r in results) else 2
    if strict and any(r["status"] == "skip" for r in results):
        print("strict mode: skipped tests count as failure", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", type=Path, default=REPO_DEFAULT,
                    help="repo root (default: two levels above this file)")
    ap.add_argument("--json", metavar="PATH", help="write JSON report")
    ap.add_argument("--strict", action="store_true",
                    help="treat SKIP as failure")
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("shellcheck")
    p.add_argument("--severity", default="warning",
                   choices=["error", "warning", "info", "style"])

    p = sub.add_parser("dry-run")
    p.add_argument("--timeout", type=int, default=30)

    def add_qemu_args(parser):
        parser.add_argument("--iso", type=Path, required=True)
        parser.add_argument("--timeout", type=int, default=120,
                            help="seconds to let the guest boot")
        parser.add_argument("--memory", type=int, default=2048)
        parser.add_argument("--expect", help="regex required in output")
        parser.add_argument("--fail-on", help="regex that fails the test")
        parser.add_argument("--require-display", action="store_true",
                            help="require a non-blank framebuffer")
        parser.add_argument("--secure-boot", action="store_true",
                            help="use the OVMF Secure Boot firmware variant")
        parser.add_argument("--keep-artifacts", type=Path,
                            help="dir for serial log + screenshot")

    add_qemu_args(sub.add_parser("qemu-boot"))
    p = sub.add_parser("all")
    p.add_argument("--severity", default="warning",
                   choices=["error", "warning", "info", "style"])
    p.add_argument("--dry-run-timeout", type=int, default=30)
    p.add_argument("--iso", type=Path, help="also run qemu-boot on this ISO")
    p.add_argument("--timeout", type=int, default=120)
    p.add_argument("--memory", type=int, default=2048)
    p.add_argument("--expect")
    p.add_argument("--fail-on")
    p.add_argument("--require-display", action="store_true")
    p.add_argument("--secure-boot", action="store_true")
    p.add_argument("--keep-artifacts", type=Path)

    args = ap.parse_args(argv)
    repo = args.repo.resolve()
    if not repo.is_dir():
        print(f"repo not found: {repo}", file=sys.stderr)
        return 2

    if args.command == "shellcheck":
        results = [run_shellcheck(repo, args.severity)]
    elif args.command == "dry-run":
        results = [run_dry_runs(repo, args.timeout)]
    elif args.command == "qemu-boot":
        results = [run_qemu_boot(
            args.iso, timeout=args.timeout, memory_mb=args.memory,
            expect=args.expect, fail_on=args.fail_on,
            require_display=args.require_display,
            keep_artifacts=args.keep_artifacts,
            secure_boot=args.secure_boot)]
    else:  # all
        results = [run_shellcheck(repo, args.severity),
                   run_dry_runs(repo, args.dry_run_timeout)]
        if args.iso:
            results.append(run_qemu_boot(
                args.iso, timeout=args.timeout, memory_mb=args.memory,
                expect=args.expect, fail_on=args.fail_on,
                require_display=args.require_display,
                keep_artifacts=args.keep_artifacts,
                secure_boot=args.secure_boot))
    return emit(results, args.json, args.strict)


if __name__ == "__main__":
    sys.exit(main())
