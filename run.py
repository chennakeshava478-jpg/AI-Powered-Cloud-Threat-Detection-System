"""Starts the whole project. In VS Code open this file and press the Run button (or F5).

The first run creates a private .venv folder, installs the libraries and trains the model.
Later runs start in a few seconds. Press Ctrl+C in the terminal to stop.
"""
import hashlib
import os
import socket
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV = ROOT / ".venv"
PYTHON = VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
STAMP = VENV / "installed.txt"


def setup():
    if sys.version_info < (3, 10):
        sys.exit("Python 3.10 or newer is needed. Install it from https://www.python.org/downloads/")
    wanted = hashlib.sha256((ROOT / "requirements.txt").read_bytes()).hexdigest()
    if PYTHON.exists() and STAMP.exists() and STAMP.read_text() == wanted:
        return
    print("First run: installing libraries. This needs internet and can take a few minutes ...", flush=True)
    # --clear also repairs a .venv copied from another computer
    subprocess.run([sys.executable, "-m", "venv", "--clear", str(VENV)], check=True)
    subprocess.run([str(PYTHON), "-m", "pip", "install", "--disable-pip-version-check", "-q",
                    "-r", str(ROOT / "requirements.txt")], check=True)
    STAMP.write_text(wanted)


def free_port(first):
    for port in range(first, first + 50):
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    sys.exit("No free network port was found.")


def wait_for(url, process, seconds=180):
    end = time.time() + seconds
    while time.time() < end:
        if process.poll() is not None:
            sys.exit("A part of the project stopped. Read the error message above.")
        try:
            with urllib.request.urlopen(url, timeout=2):
                return
        except OSError:
            time.sleep(0.5)
    sys.exit(f"{url} did not start in time.")


def main():
    setup()
    env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONUTF8": "1", "NO_PROXY": "127.0.0.1,localhost"}
    if not (ROOT / "models" / "detector.joblib").exists():
        subprocess.run([str(PYTHON), "-m", "core.train"], cwd=ROOT, env=env, check=True)
    running = []
    try:
        api_port = free_port(8000)
        api = f"http://127.0.0.1:{api_port}"
        running.append(subprocess.Popen([str(PYTHON), "-m", "uvicorn", "api.main:app", "--host", "127.0.0.1",
                                         "--port", str(api_port), "--log-level", "warning"], cwd=ROOT, env=env))
        wait_for(api + "/health", running[0])
        ui_port = free_port(8501)
        page = f"http://127.0.0.1:{ui_port}"
        running.append(subprocess.Popen(
            [str(PYTHON), "-m", "streamlit", "run", "dashboard/app.py", "--server.address", "127.0.0.1",
             "--server.port", str(ui_port), "--server.headless", "true"], cwd=ROOT, env={**env, "API_URL": api}))
        wait_for(page + "/_stcore/health", running[1])
        print(f"\n  Dashboard: {page}\n  API docs:  {api}/docs\n  Press Ctrl+C to stop.\n", flush=True)
        if "--no-browser" not in sys.argv:
            webbrowser.open(page)
        while all(p.poll() is None for p in running):
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping ...")
    finally:
        for p in running:
            if p.poll() is None:
                p.terminate()
        for p in running:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as err:
        sys.exit(f"\nSetup failed at: {' '.join(map(str, err.cmd))}\nCheck your internet connection and run again.")
