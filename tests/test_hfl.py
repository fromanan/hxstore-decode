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


def test_hfl_payload_validates_repeated_length_and_complete_lz4():
    from hxdecode.hfl import decode_hfl_payload

    payload = b"fixture"
    compressed = bytes([len(payload) << 4]) + payload
    size = 40 + len(compressed)
    header = struct.pack("<7I", size, 40 + len(payload), 0, 0, 2, 40 + len(payload), 2)
    data = header + b"\xde\xad\xbe\xef" + struct.pack("<2I", 0, 40) + compressed
    frame = HflFrame(0, size)
    assert decode_hfl_payload(data, frame) == payload
    assert decode_hfl_payload(data[:-1], frame) is None
    assert decode_hfl_payload(data[:20] + bytes(4) + data[24:], frame) is None
