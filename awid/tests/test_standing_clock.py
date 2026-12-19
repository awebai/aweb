"""The kernel's clock as the verifier's time evidence (awid.standing_clock).

The readings are adjtimex(2)'s own struct, filled as the kernel fills it."""

import ctypes
import errno
import sys
import time
from datetime import timedelta

import pytest

from awid.standing_clock import (
    KERNEL_CLOCK_CEILING,
    QualifiedClock,
    _ADJTIMEX,
    _Timex,
    kernel_clock_evidence,
    kernel_clock_report,
)

TIME_OK, TIME_INS, TIME_DEL, TIME_OOP, TIME_WAIT, TIME_ERROR = range(6)
STA_PLL, STA_UNSYNC, STA_CLOCKERR, STA_NANO = 0x0001, 0x0040, 0x1000, 0x2000
UTC = 1_800_000_000


class Kernel:
    """adjtimex's answer, and the elapsed clock it is read on."""

    def __init__(self, state=TIME_OK, status=STA_PLL, **fields) -> None:
        self.state = state
        self.fields = dict(
            time_sec=UTC, time_usec=250_000, maxerror=40_000, status=status
        )
        self.fields.update(fields)
        self.now = 100.0
        self.asked: list[int] = []

    def adjtimex(self, reading: _Timex) -> int:
        self.asked.append(reading.modes)
        for name, value in self.fields.items():
            setattr(reading, name, value)
        self.now += 0.002
        return self.state

    def evidence(self):
        return kernel_clock_evidence(adjtimex=self.adjtimex, elapsed=lambda: self.now)

    def clock(self):
        return QualifiedClock(
            elapsed=lambda: self.now,
            evidence=self.evidence,
            ceiling=KERNEL_CLOCK_CEILING,
        )


def test_the_evidence_is_the_kernels_time_within_its_own_bound():
    kernel = Kernel(offset=-3_000)
    evidence = kernel.evidence()
    assert evidence.utc_at_acquisition == pytest.approx(UTC + 0.25)
    # The kernel's bound, the correction not yet applied, and the read itself.
    assert evidence.error_bound == pytest.approx(0.040 + 0.003 + 0.002)
    assert evidence.acquired_at == 100.0
    assert kernel.asked == [0], "the kernel's clock is read, never set"


def test_a_kernel_that_counts_nanoseconds_is_read_in_them():
    evidence = Kernel(
        status=STA_PLL | STA_NANO, time_usec=250_000_000, offset=3_000_000
    ).evidence()
    assert evidence.utc_at_acquisition == pytest.approx(UTC + 0.25)
    # maxerror is in microseconds all the same.
    assert evidence.error_bound == pytest.approx(0.040 + 0.003 + 0.002)


@pytest.mark.parametrize("state", [TIME_OK, TIME_INS, TIME_DEL, TIME_WAIT])
def test_a_synchronised_clock_is_qualified(state):
    now = Kernel(state=state).clock()()
    assert now is not None
    assert now.latest - now.earliest < timedelta(seconds=0.1)


@pytest.mark.parametrize(
    ("state", "status"),
    [
        (TIME_ERROR, STA_PLL | STA_UNSYNC),
        (TIME_ERROR, STA_PLL | STA_CLOCKERR),
        (TIME_ERROR, STA_PLL),
        (TIME_OK, STA_PLL | STA_UNSYNC),
        (TIME_OK, STA_PLL | STA_CLOCKERR),
        (TIME_OOP, STA_PLL),
        (-1, STA_PLL),
    ],
    ids=[
        "unsynchronised",
        "clock-error",
        "error-alone",
        "unsync-alone",
        "clockerr-alone",
        "inside-a-leap-second",
        "refused-call",
    ],
)
def test_a_clock_the_kernel_does_not_vouch_for_is_not_qualified(state, status):
    kernel = Kernel(state=state, status=status)
    assert kernel.evidence() is None
    assert kernel.clock()() is None


def test_a_bound_past_the_ceiling_is_not_qualified_until_the_next_synchronisation():
    kernel = Kernel()
    clock = kernel.clock()
    # systemd-timesyncd's longest interval: 2048 s at 500 ppm.
    kernel.fields["maxerror"] = 1_024_000
    assert clock() is not None
    kernel.fields["maxerror"] = 1_300_000
    assert clock() is None
    kernel.now += 1.0
    kernel.fields["maxerror"] = 0
    assert clock() is not None


def test_without_the_kernels_call_there_is_no_evidence():
    assert kernel_clock_evidence(adjtimex=None, elapsed=time.monotonic) is None
    assert kernel_clock_evidence(adjtimex=Kernel().adjtimex, elapsed=None) is None


@pytest.mark.skipif(sys.platform != "linux", reason="the elapsed clock is Linux's")
def test_the_report_says_whether_the_clock_is_trusted_and_why():
    assert kernel_clock_report(adjtimex=Kernel().adjtimex) == (
        "trusted: adjtimex state 0, status 0x1, maxerror 40000 us"
    )
    assert kernel_clock_report(
        adjtimex=Kernel(TIME_ERROR, STA_UNSYNC, maxerror=16_000_000).adjtimex
    ) == ("not trusted: adjtimex state 5, status 0x40, maxerror 16000000 us")
    assert kernel_clock_report(adjtimex=Kernel(maxerror=1_300_000).adjtimex) == (
        "not trusted: adjtimex state 0, status 0x1, maxerror 1300000 us"
    )

    def refused(_reading):
        ctypes.set_errno(errno.EPERM)
        return -1

    assert kernel_clock_report(adjtimex=refused) == (
        "not trusted: adjtimex failed (EPERM)"
    )


def test_the_report_says_where_there_is_no_such_kernel():
    assert kernel_clock_report(adjtimex=None).startswith("not trusted: only")


@pytest.mark.skipif(sys.platform != "linux", reason="adjtimex(2) is Linux's")
def test_this_kernels_own_answer_is_read_where_the_kernel_writes_it():
    assert ctypes.sizeof(_Timex) == 208
    reading = _Timex()
    state = _ADJTIMEX(reading)
    assert TIME_OK <= state <= TIME_ERROR
    second = reading.time_usec / (1e9 if reading.status & STA_NANO else 1e6)
    assert reading.time_sec + second == pytest.approx(time.time(), abs=2)
    # The tick, microseconds per USER_HZ: far into the struct, and never zero.
    assert 9_000 <= reading.tick <= 11_000
    assert reading.maxerror >= 0
