import argparse
import logging
import os
import threading
import webbrowser
from pathlib import Path

from waitress import serve

from .app import create_app
from .feeds import FeedUpdater
from .reputation import PROVIDERS
from .store import Store


def read_keys(env_file: Path) -> dict[str, str]:
    """Read API keys from .env; real environment variables win."""
    values = {}
    if env_file.is_file():
        for line in env_file.read_text("utf-8-sig").splitlines():
            name, sep, value = line.partition("=")
            if sep and not name.lstrip().startswith("#"):
                values[name.strip()] = value.strip().strip("\"'")
    names = {env for _, env, _, _ in PROVIDERS.values()}
    return {n: os.environ.get(n) or values.get(n, "") for n in names}


def main():
    parser = argparse.ArgumentParser(prog="iochunter", description="Local IOC hunting web app")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--data", type=Path, default=Path("iochunter-data"),
                        help="folder for the database (default: ./iochunter-data)")
    parser.add_argument("--no-auto-update", action="store_true",
                        help="only download feeds when asked to")
    parser.add_argument("--no-browser", action="store_true", help="do not open the browser")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    keys = read_keys(Path(".env"))
    store = Store(args.data / "iochunter.db")
    updater = FeedUpdater(store, keys["ABUSECH_AUTH_KEY"])
    app = create_app(store, keys, updater)
    if not args.no_auto_update:
        threading.Thread(target=updater.run_forever, daemon=True).start()
    url = f"http://127.0.0.1:{args.port}"
    print(f"iochunter is running at {url} (press Ctrl+C to stop)")
    if not args.no_browser:
        threading.Timer(1, webbrowser.open, [url]).start()
    serve(app, host="127.0.0.1", port=args.port, threads=8)


if __name__ == "__main__":
    main()
