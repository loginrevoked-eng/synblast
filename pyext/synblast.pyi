from collections.abc import Sequence
from typing import TypedDict

class Bucket(TypedDict):
    start: str
    width: int
    permutation_seed: int
    permutation_current: int

class SynBlastStats:
    started: int
    pkts: int
    open: int
    closed: int
    alive: int
    tx: int
    rx: int
    space: int
    covered: int

    def summary(self) -> str: ...

class SynBlast:
    def __init__(
        self,
        cidr: str = "10.4.81.0/24",
        ports: Sequence[int] | None = None,
        source_port: int = 8080,
        pps: int = 1000,
        tick_ms: int = 100,
        key: str = "yomomma-needs-a-big-boy",
        flags: int = 0,
    ) -> None: ...
    def start(self) -> SynBlast: ...
    def wait(
        self,
        component: int = 3,
        quit_timeout_ms: int = 0xFFFFFFFF,
        tx_timeout_ms: int = 0xFFFFFFFF,
        rx_timeout_ms: int = 0xFFFFFFFF,
        replies_wait_ms: int = 0,
    ) -> None: ...
    def stop(self, reason: int = 2, message: str = "Stopped from Python") -> None: ...
    def next_host(self, which: str = "alive") -> tuple[str, int] | None: ...
    def stats(self) -> SynBlastStats: ...
    def get_pps(self) -> int: ...
    def beol_cb(self, buckets: list[Bucket]) -> None: ...
    def set_logging_off(self) -> int: ...

WAIT_QUIT: int
WAIT_TX: int
WAIT_RX: int
WAIT_ALL: int
QUIT_RX_DIED: int
QUIT_TX_DIED: int
QUIT_CTRL_C: int
QUIT_PICKER_ERROR_OCCURED: int
QUIT_TX_FINISHED: int
PICKER_FLAG_NONE: int
PICKER_EXCLUDE_PRIVATE_RANGES: int
