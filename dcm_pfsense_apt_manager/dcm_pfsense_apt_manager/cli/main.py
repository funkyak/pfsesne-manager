"""Command-line interface (python main.py ...): the monitoring daemon and one-off actions."""
import json
import logging

import click

from .. import config
from ..core import engine, state
from ..core.monitor import Monitor


@click.group()
def cli():
    """DCM Pfsense APT Manager."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")


@cli.command()
def monitor():
    """Run the background monitoring daemon (checks, enforcement, block list jobs)."""
    Monitor().forever()


def _one(action):
    m = Monitor()
    st = m.run(action)
    s = state.status(m.db)
    click.echo(f"{st}\n{s['detail']}")
    raise SystemExit(0 if st in ("same", "baseline", "reverted") else 1)


@cli.command()
def baseline():
    """Capture the running config as the known-good baseline."""
    _one("baseline")


@cli.command()
def check():
    """Compare the firewall with the baseline (changes nothing)."""
    _one("check")


@cli.command()
def enforce():
    """Check, and put a change back if enforcement mode (or the rule lock) is on."""
    _one("enforce")


@cli.command()
def status():
    """The latest status as JSON."""
    db = state.connect()
    s = state.status(db)
    cfg = config.load()
    base = engine.baseline()
    click.echo(json.dumps({"host": cfg["pfsense_host"], "enforcement": cfg["enforcement_enabled"],
                           "method": cfg["enforcement_method"], "state": s["state"], "last_check": s["last_run"],
                           "baseline": base["taken"] if base else None}, indent=2))


@cli.command("set-password")
@click.password_option(help="the new web interface password")
def set_password(password):
    """Set the web interface password (user admin)."""
    cfg = config.load()
    config.set_web_password(cfg, password)
    config.save(cfg)
    click.echo("web password changed")
