"""Give each Windows run its own base when a shared pytest temp directory has restrictive ACLs."""
import sys
import tempfile


def pytest_configure(config):
    if sys.platform == "win32" and config.option.basetemp is None:
        work = tempfile.TemporaryDirectory(prefix="txt2pcap-tests-")
        config.option.basetemp = work.name
        config.add_cleanup(work.cleanup)
