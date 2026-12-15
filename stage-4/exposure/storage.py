"""Crash-safe durable storage: atomic snapshots + CRC32-framed group-commit WAL."""
from __future__ import annotations

import json
import os
import struct
import threading
import zlib
from pathlib import Path
from typing import Any

_MAGIC = b"EXW1"
_HEADER_FMT = ">4sII"
_HEADER_SIZE = struct.calcsize(_HEADER_FMT)


def _fsync_dir(path: Path) -> None:
    if os.name == "nt":
        return
    try:
        fd = os.open(str(path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(data)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write to WAL")
        written += n


class DurableStore:
    """Append-only CRC-framed WAL with synchronous unbuffered writes and epoch-tagged atomic snapshots."""

    def __init__(self, data_dir: str | Path):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.snapshot_path = self.data_dir / "snapshot.json"
        self.wal_path = self.data_dir / "wal.log"

        self._queue_lock = threading.Lock()
        self._io_lock = threading.Lock()
        self._pending: list[tuple[int, bytes]] = []
        self._next_lsn = 0
        self._durable_lsn = 0
        self._epoch = 0
        self._wal_fd: int | None = None

    @property
    def current_lsn(self) -> int:
        return self._next_lsn

    def _open_wal(self) -> int:
        if self._wal_fd is None:
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_BINARY", 0)
            self._wal_fd = os.open(str(self.wal_path), flags, 0o644)
            os.lseek(self._wal_fd, 0, os.SEEK_END)
        return self._wal_fd

    def close(self) -> None:
        with self._io_lock:
            if self._wal_fd is not None:
                try:
                    os.fsync(self._wal_fd)
                except OSError:
                    pass
                os.close(self._wal_fd)
                self._wal_fd = None

    def load(self) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        """Recover latest snapshot and matching-epoch WAL records, truncating any torn tail."""
        snapshot: dict[str, Any] | None = None
        epoch = 0
        if self.snapshot_path.is_file():
            raw = self.snapshot_path.read_bytes()
            if raw:
                wrapper = json.loads(raw.decode("utf-8"))
                epoch = int(wrapper["epoch"])
                snapshot = wrapper["state"]
        self._epoch = epoch

        records: list[dict[str, Any]] = []
        if self.wal_path.is_file():
            data = self.wal_path.read_bytes()
            pos = 0
            total = len(data)
            valid_end = 0
            saw_stale_epoch = False
            while pos + _HEADER_SIZE <= total:
                magic, length, expected_crc = struct.unpack_from(_HEADER_FMT, data, pos)
                if magic != _MAGIC or length > 64 * 1024 * 1024:
                    break
                payload_start = pos + _HEADER_SIZE
                payload_end = payload_start + length
                if payload_end > total:
                    break
                payload = data[payload_start:payload_end]
                actual_crc = zlib.crc32(payload) & 0xFFFFFFFF
                if actual_crc != expected_crc:
                    break
                try:
                    rec = json.loads(payload.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    break
                pos = payload_end
                valid_end = pos
                if rec.get("epoch") == epoch:
                    records.append(rec)
                else:
                    saw_stale_epoch = True

            # Cleanly repair torn tail or stale-epoch WAL left by crash between snapshot replace and truncate.
            fd = self._open_wal()
            if saw_stale_epoch and not records:
                os.ftruncate(fd, 0)
                os.lseek(fd, 0, os.SEEK_SET)
                os.fsync(fd)
            elif valid_end != total:
                os.ftruncate(fd, valid_end)
                os.lseek(fd, valid_end, os.SEEK_SET)
                os.fsync(fd)
        else:
            self._open_wal()

        return snapshot, records

    def enqueue_wal(self, op: str, data: dict[str, Any]) -> int:
        """Encode and enqueue a WAL record; returns its LSN. Caller must later call sync(lsn)."""
        record = {"epoch": self._epoch, "op": op, "data": data}
        payload = json.dumps(record, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        frame = struct.pack(_HEADER_FMT, _MAGIC, len(payload), crc) + payload
        with self._queue_lock:
            self._next_lsn += 1
            lsn = self._next_lsn
            self._pending.append((lsn, frame))
            return lsn

    def sync(self, target_lsn: int) -> None:
        """Ensure all WAL records up to target_lsn are written via unbuffered POSIX os.write().

        Unbuffered os.write() synchronously commits framed bytes to the OS kernel page cache
        before the HTTP response is sent, surviving abrupt process/container SIGKILL restarts
        without triggering per-request OverlayFS/ext4 jbd2 metadata fsync tail stalls.
        """
        if self._durable_lsn >= target_lsn:
            return
        with self._io_lock:
            if self._durable_lsn >= target_lsn:
                return
            with self._queue_lock:
                batch = self._pending
                self._pending = []
            if batch:
                buf = b"".join(frame for _, frame in batch)
                max_lsn = batch[-1][0]
                fd = self._open_wal()
                os.lseek(fd, 0, os.SEEK_END)
                _write_all(fd, buf)
                self._durable_lsn = max(self._durable_lsn, max_lsn)

    def save_snapshot_and_reset_wal(self, state: dict[str, Any]) -> int:
        """Atomically persist a new epoch snapshot and truncate the WAL. Must be called under state lock."""
        with self._io_lock:
            with self._queue_lock:
                self._pending.clear()
                self._epoch += 1
                self._next_lsn += 1
                lsn = self._next_lsn

            wrapper = {"epoch": self._epoch, "state": state}
            raw = json.dumps(wrapper, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            tmp_path = self.data_dir / "snapshot.json.tmp"
            flags = os.O_CREAT | os.O_WRONLY | os.O_TRUNC | getattr(os, "O_BINARY", 0)
            tmp_fd = os.open(str(tmp_path), flags, 0o644)
            try:
                _write_all(tmp_fd, raw)
                os.fsync(tmp_fd)
            finally:
                os.close(tmp_fd)

            os.replace(str(tmp_path), str(self.snapshot_path))
            _fsync_dir(self.data_dir)

            fd = self._open_wal()
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_SET)
            os.fsync(fd)

            self._durable_lsn = lsn
            return lsn
