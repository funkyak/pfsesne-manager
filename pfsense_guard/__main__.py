"""python -m pfsense_guard serve                 the web dashboard and the worker (what the container runs)
python -m pfsense_guard baseline|check|enforce NAME   one firewall, once, from the command line"""
import argparse
import logging
import os
import sys

from . import monitor, store


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pfsense_guard", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="the web dashboard and the worker")
    s.add_argument("--listen", default=os.environ.get("GUARD_LISTEN", "0.0.0.0:5000"))
    for name in ("baseline", "check", "enforce"):
        sub.add_parser(name, help=f"{name} one firewall now").add_argument("firewall")
    a = ap.parse_args(argv)
    os.umask(0o077)                     # the database, baselines and evidence hold password hashes and keys
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if a.cmd == "serve":
        from waitress import serve

        from .web import create_app
        app = create_app()
        monitor.Monitor(store.connect()).start()
        host, _, port = a.listen.rpartition(":")
        serve(app, host=host.strip("[]") or "0.0.0.0", port=int(port), threads=8)
        return 0
    db = store.connect()
    if store.firewall(db, a.firewall) is None:
        print(f"no firewall named {a.firewall}", file=sys.stderr)
        return 2
    state = monitor.Monitor(db).run_one(a.firewall, a.cmd)
    fw = store.firewall(db, a.firewall)
    print(f"{a.firewall}: {state}\n{fw['detail']}")
    return 0 if state in ("same", "baseline", "reverted") else 1


if __name__ == "__main__":
    sys.exit(main())
