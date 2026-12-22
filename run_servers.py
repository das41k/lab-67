"""Запуск обоих серверов одной командой: python run_servers.py."""

import subprocess
import sys
import time

from authorization_server.config import get_settings as get_auth_settings
from resource_server.config import get_settings as get_resource_settings


def main() -> int:
    auth_settings = get_auth_settings()
    resource_settings = get_resource_settings()

    commands = [
        (
            "Authorization Server",
            auth_settings.issuer,
            [
                sys.executable,
                "-m",
                "uvicorn",
                "authorization_server.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(auth_settings.port),
            ],
        ),
        (
            "Resource Server",
            f"http://127.0.0.1:{resource_settings.port}",
            [
                sys.executable,
                "-m",
                "uvicorn",
                "resource_server.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(resource_settings.port),
            ],
        ),
    ]

    processes: list[tuple[str, subprocess.Popen]] = []
    try:
        for name, url, command in commands:
            print(f"Запуск {name}: {url} (Swagger: {url}/docs)", flush=True)
            processes.append((name, subprocess.Popen(command)))

        while True:
            for name, process in processes:
                if process.poll() is not None:
                    print(f"{name} завершился с кодом {process.returncode}", flush=True)
                    return 1
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nОстановка серверов...", flush=True)
        return 0
    finally:
        for _, process in processes:
            if process.poll() is None:
                process.terminate()
        for _, process in processes:
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()


if __name__ == "__main__":
    raise SystemExit(main())
