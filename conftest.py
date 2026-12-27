"""Give each Windows run its own base when a shared pytest temp directory has restrictive ACLs."""
import sys
import tempfile
from pathlib import Path


# A checkout nested beside the app may have its own fixtures and dependencies.
collect_ignore = [p.name for p in Path(__file__).parent.iterdir() if p.is_dir() and (p / ".git").exists()]


def pytest_configure(config):
    if sys.platform == "win32" and config.option.basetemp is None:
        work = tempfile.TemporaryDirectory(prefix="txt2pcap-tests-")
        config.option.basetemp = work.name
        config.add_cleanup(work.cleanup)
