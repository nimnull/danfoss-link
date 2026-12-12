#!/usr/bin/env python3
"""Self-checks for the parts of the bridge that are not a straight API call.

Run inside the bridge image (paho-mqtt must import):
    docker exec dlre-helper /opt/br/bin/python /bridge/test_bridge.py
"""
import threading
import time
from unittest import mock

import mqtt_bridge
from mqtt_bridge import Coalescer, mode_active


def test_coalescer_dedups_burst():
    """N requests inside the settle window collapse to one take()."""
    c = Coalescer()
    for _ in range(8):  # script.heating_restore_schedule_local writes 8 setpoints
        c.request(0.05)
    time.sleep(0.1)
    assert c.take() is True, "first take must claim the pending deadline"
    assert c.take() is False, "deadline must be claimed exactly once"


def test_coalescer_keeps_earliest_deadline():
    """A later request never pushes a nearer deadline out."""
    c = Coalescer()
    c.request(0.05)
    c.request(10.0)
    time.sleep(0.1)
    assert c.take() is True, "earliest deadline must win"


def test_coalescer_not_due_before_delay():
    c = Coalescer()
    c.request(5.0)
    assert c.take() is False, "a future deadline is not due yet"


def test_coalescer_idle_is_not_due():
    assert Coalescer().take() is False


def test_wait_returns_on_request():
    """wait() unblocks when another thread requests, not only on timeout."""
    c = Coalescer()
    threading.Timer(0.1, c.request, args=(0.0,)).start()
    t0 = time.monotonic()
    c.wait(10.0)
    assert time.monotonic() - t0 < 2.0, "wait() must wake on request()"


def test_wait_bounded_by_pending_deadline():
    c = Coalescer()
    c.request(0.2)
    c._event.clear()  # drop the wake set by request(), leaving only the deadline
    t0 = time.monotonic()
    c.wait(10.0)
    assert time.monotonic() - t0 < 2.0, "wait() must not sleep past the deadline"


def test_mode_active_reads_bare_world_list():
    """/api/world nests modes as a bare list; /api/modes wraps it in content."""
    modes = [
        {"type": "AtHome", "state": "Inactive"},
        {"type": "Pause", "state": "Active"},
    ]
    assert mode_active(modes, "Pause") is True
    assert mode_active(modes, "Vacation") is False
    assert mode_active({"content": modes}, "Pause") is True
    assert mode_active(None, "Pause") is None


def run_poll_loop(seconds, poll_seconds, status):
    """Run poll_loop against a fake peer. `status(n)` gives the n-th grid state.
    Returns the peer operations called and the availability values published."""
    ops = []

    def fake_peer_op(operation, **params):
        ops.append(operation)
        if operation == "status":
            return {"connected_to_mdg": status(ops.count("status"))}
        if operation == "cc-request":
            return {"result": "ok", "payload": {"content": {}}}
        return {}

    client, stopping = mock.Mock(), threading.Event()
    with mock.patch.multiple(mqtt_bridge, peer_op=fake_peer_op,
                             POLL_SECONDS=poll_seconds, _refresh=Coalescer()):
        loop = threading.Thread(target=mqtt_bridge.poll_loop, args=(client, stopping))
        loop.start()
        time.sleep(seconds)
        stopping.set()
        mqtt_bridge.request_refresh(0.0)
        loop.join(5.0)
    assert not loop.is_alive(), "poll_loop must stop"
    availability = [c.args[1] for c in client.publish.call_args_list
                    if c.args[0] == mqtt_bridge.T_AVAILABILITY]
    return ops, availability


def test_poll_loop_detached_keeps_poll_cadence():
    """A detached peer is asked to connect once per POLL_SECONDS."""
    ops, _ = run_poll_loop(0.5, 30.0, lambda n: False)
    assert ops.count("connect") <= 2, f"{ops.count('connect')} connects in 0.5 s"


def test_poll_loop_reads_cc_after_reconnect():
    """A grid blip ends with a fresh CC read and availability back online."""
    ops, availability = run_poll_loop(1.0, 0.1, lambda n: n != 3)
    assert ops.count("cc-request") == 2, "one read at start, one after the blip"
    assert availability == ["online", "offline", "online"], availability


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()
            print(f"ok  {name}")
    print("all checks passed")
