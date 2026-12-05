import struct

from hxdecode.hfl import HflFrame, iter_hfl_frames


def test_hfl_frames_require_successor_and_recover_after_a_gap():
    def frame(payload, size=None):
        return struct.pack("<I", size if size is not None else 32 + len(payload)) + (
            bytes(24) + b"\xde\xad\xbe\xef" + payload
        )

    first = frame(b"payload\xde\xad\xbe\xef")
    bad = frame(b"bad", size=1)
    recovered = frame(b"valid")
    final = frame(b"unverified")
    assert list(iter_hfl_frames(first + bad + recovered + final)) == [
        HflFrame(0, len(first)),
        HflFrame(len(first) + len(bad), len(recovered)),
    ]
    assert list(iter_hfl_frames(first)) == []
