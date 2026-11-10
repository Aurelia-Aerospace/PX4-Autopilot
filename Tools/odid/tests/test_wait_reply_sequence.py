#!/usr/bin/env python3
"""Offline check: a late reply to a retried OTA chunk must not be taken as the next chunk's reply."""
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.argv = ["x", "--operator-key", "unused", "--firmware", "unused"]  # module parses args at import
import update_rid_firmware as u


class FakeMav:
    def __init__(self, replies): self.replies = list(replies)
    def recv_match(self, **_): return self.replies.pop(0) if self.replies else None


OTA = u.SECURE_COMMAND_OTA_CHUNK
stale = SimpleNamespace(operation=OTA, sequence=4, result=u.MAV_RESULT_ACCEPTED)  # chunk 2, retried
fresh = SimpleNamespace(operation=OTA, sequence=5, result=4)                     # chunk 3 actually failed

assert u.wait_reply(FakeMav([stale, fresh]), OTA, timeout=2, sequence=5) is fresh
assert u.wait_reply(FakeMav([stale]), OTA, timeout=1.5, sequence=5) is None
assert u.wait_reply(FakeMav([stale]), OTA, timeout=1) is stale  # no sequence: old behaviour
print("ok")
