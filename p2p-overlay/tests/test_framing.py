"""E1-4, E1-5, E1-6: кодек кадров, потоковый декодер, ограничения."""
import random
import struct
import unittest

from overlay.protocol.messages import Flags, MsgType
from overlay.transport.framing import (
    HEADER_FORMAT,
    HEADER_SIZE,
    Frame,
    FrameDecoder,
    FrameTooLarge,
    TruncatedFrame,
    UnsupportedVersion,
    encode_frame,
)


def make_frames(n: int, rng: random.Random) -> list[Frame]:
    frames = []
    for i in range(n):
        size = rng.choice([0, 1, 17, 255, 1024, 4096, 65_536])
        size = rng.randint(0, size) if size else 0
        frames.append(
            Frame(
                type=rng.choice(list(MsgType)),
                payload=rng.randbytes(size),
                flags=rng.choice([0, int(Flags.RESPONSE), int(Flags.ERROR)]),
            )
        )
    return frames


class HeaderTests(unittest.TestCase):
    def test_header_is_24_bytes(self):
        self.assertEqual(HEADER_SIZE, 24)
        data = encode_frame(Frame(type=MsgType.PING, payload=b""))
        self.assertEqual(len(data), 24)

    def test_roundtrip_and_byte_order(self):
        f = Frame(type=MsgType.STORE_REQUEST, payload=b"hello", flags=0x0102,
                  request_id=bytes(range(16)))
        data = encode_frame(f)
        # big-endian: flags 0x0102 -> 01 02, length 5 -> 00 00 00 05
        self.assertEqual(data[2:4], b"\x01\x02")
        self.assertEqual(data[20:24], b"\x00\x00\x00\x05")
        out = FrameDecoder().feed(data)
        self.assertEqual(out, [f])

    def test_encode_rejects_oversized_payload(self):
        with self.assertRaises(FrameTooLarge):
            encode_frame(Frame(type=1, payload=bytes(65_537)))


class StreamDecoderTests(unittest.TestCase):
    def test_100_frames_random_chunking(self):
        """Автотест из ТЗ: 100 кадров переменной длины, случайное разбиение."""
        for seed in range(20):
            rng = random.Random(seed)
            frames = make_frames(100, rng)
            stream = b"".join(encode_frame(f) for f in frames)
            dec = FrameDecoder()
            got: list[Frame] = []
            pos = 0
            while pos < len(stream):
                step = rng.choice([1, 2, 3, 7, 23, 24, 25, 100, 1500, 70_000])
                got.extend(dec.feed(stream[pos:pos + step]))
                pos += step
            dec.finish()
            self.assertEqual(got, frames, f"seed={seed}")

    def test_byte_by_byte(self):
        frames = make_frames(10, random.Random(1))
        dec = FrameDecoder()
        got = []
        for b in b"".join(encode_frame(f) for f in frames):
            got.extend(dec.feed(bytes([b])))
        self.assertEqual(got, frames)

    def test_several_frames_in_one_read(self):
        frames = [Frame(type=MsgType.PING, payload=bytes([i]) * i) for i in range(5)]
        stream = b"".join(encode_frame(f) for f in frames)
        self.assertEqual(FrameDecoder().feed(stream), frames)

    def test_partial_header_and_partial_payload(self):
        f = Frame(type=MsgType.PING, payload=b"x" * 100)
        data = encode_frame(f)
        dec = FrameDecoder()
        self.assertEqual(dec.feed(data[:10]), [])           # часть заголовка
        self.assertTrue(dec.has_partial)
        self.assertEqual(dec.feed(data[10:60]), [])         # часть payload
        self.assertEqual(dec.feed(data[60:]), [f])
        self.assertFalse(dec.has_partial)


class LimitTests(unittest.TestCase):
    def test_oversized_length_rejected_before_payload_is_read(self):
        """Длина проверяется сразу по заголовку: payload не ждём и не копим."""
        header = struct.pack(HEADER_FORMAT, 1, int(MsgType.PING), 0,
                             bytes(16), 4_000_000_000)
        dec = FrameDecoder(max_payload=65_536)
        with self.assertRaises(FrameTooLarge):
            dec.feed(header)  # ни одного байта payload не получено
        self.assertLessEqual(dec.buffered, HEADER_SIZE)

    def test_exact_limit_is_accepted(self):
        f = Frame(type=MsgType.APP_MESSAGE, payload=bytes(65_536))
        self.assertEqual(FrameDecoder().feed(encode_frame(f)), [f])

    def test_limit_plus_one_rejected(self):
        header = struct.pack(HEADER_FORMAT, 1, 1, 0, bytes(16), 65_537)
        with self.assertRaises(FrameTooLarge):
            FrameDecoder().feed(header)

    def test_unsupported_version(self):
        header = struct.pack(HEADER_FORMAT, 9, 1, 0, bytes(16), 0)
        with self.assertRaises(UnsupportedVersion):
            FrameDecoder().feed(header)

    def test_unknown_type_is_still_framed(self):
        f = Frame(type=200, payload=b"abc")
        self.assertEqual(FrameDecoder().feed(encode_frame(f)), [f])

    def test_truncated_frame_on_eof(self):
        dec = FrameDecoder()
        dec.feed(encode_frame(Frame(type=1, payload=b"abcdef"))[:-2])
        with self.assertRaises(TruncatedFrame):
            dec.finish()


if __name__ == "__main__":
    unittest.main()
