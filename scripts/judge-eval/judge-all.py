#!/usr/bin/env python3
"""Run judge-eval.py against every candidate model from your 26 Dec run, one after another.

    python3 -I judge-all.py [--dir ~/.cache/tev1-eval]

Starts llama-server on port 11440 for each model, tests it, stops it. Tev1 is left out: its
weights have no released licence and it missed 9 of 24 sensitive mails. Standard library only.
"""

import argparse
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

MODELS = ["d3-lite", "kev", "d1-omni"]
PORT = 11440
URL = f"http://127.0.0.1:{PORT}"


def healthy():
    try:
        with urllib.request.urlopen(URL + "/health", timeout=2) as r:
            return r.status == 200
    except OSError:
        return False


def peak_memory(pid):
    """Peak resident memory of a running process, Linux only."""
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                return f"{int(line.split()[1]) / 1e6:.1f} GB"
    except OSError:
        pass
    return "unknown"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="~/.cache/tev1-eval")
    a = ap.parse_args()
    root = Path(a.dir).expanduser()
    server = root / "llamacpp" / "llama-b13712" / "llama-server"
    here = Path(__file__).resolve().parent
    if not server.exists():
        sys.exit(f"no llama-server at {server}")
    if healthy():
        sys.exit(f"something is already answering on port {PORT}: stop it first")

    summary = []
    for name in MODELS:
        print(f"\n===== {name}")
        with tempfile.TemporaryFile() as log:
            proc = subprocess.Popen(
                [str(server), "-m", str(root / "gguf" / f"{name}.gguf"), "--host", "127.0.0.1",
                 "--port", str(PORT), "-c", "8192", "-np", "1", "-b", "2048", "-ub", "2048",
                 "--cache-ram", "0"], stdout=log, stderr=log)
            try:
                for _ in range(120):
                    if proc.poll() is not None or healthy():
                        break
                    time.sleep(1)
                if proc.poll() is not None or not healthy():
                    log.seek(0)
                    print(log.read().decode(errors="replace")[-2000:])
                    summary.append(f"{name}: did not start")
                    continue
                r = subprocess.run([sys.executable, "-I", str(here / "judge-eval.py"), URL, name],
                                   capture_output=True, text=True)
                print(r.stdout + r.stderr)
                lines = [l for l in r.stdout.splitlines() if l.startswith(("SAFE:", "at "))]
                lines.append(f"peak memory {peak_memory(proc.pid)}")
                summary.append(f"{name}: " + (" | ".join(lines) if r.stdout else "test failed"))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

    print("\n===== summary")
    print("\n".join(summary))


if __name__ == "__main__":
    main()
