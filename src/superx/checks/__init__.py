"""Registry of all checks.

A check is a generator that takes a Cluster and yields Finding objects. `needs` names the
resources it reads. If one of them could not be read, the check is skipped and reported as
skipped, because missing data must never look like a problem (or like good health).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class Check:
    name: str
    ids: tuple
    needs: tuple
    run: Callable


CHECKS: list = []


def check(*ids, needs=()):
    def register(function):
        CHECKS.append(Check(function.__name__, ids, tuple(needs), function))
        return function
    return register


from . import config, control_plane, custom, logs, network, nodes, platform, pods, security, storage, workloads  # noqa: E402,F401
