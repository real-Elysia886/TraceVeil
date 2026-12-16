"""Safe exclusive creation for already verified candidate bytes."""

import os
from pathlib import Path

from .contracts import ContractError


def ensure_output_not_input(output_path, input_paths):
    """Reject path, symlink or hard-link aliases without revealing either path."""
    try:
        output = Path(output_path).resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        raise ContractError("invalid_output_path") from None
    output_key = os.path.normcase(str(output))
    for raw_input in input_paths:
        if raw_input is None or str(raw_input) == "-":
            continue
        try:
            source = Path(raw_input).resolve(strict=False)
        except (OSError, RuntimeError, ValueError):
            raise ContractError("invalid_input_path") from None
        if output_key == os.path.normcase(str(source)):
            raise ContractError("output_is_input")
        try:
            same = output.exists() and source.exists() and os.path.samefile(output, source)
        except OSError:
            same = False
        if same:
            raise ContractError("output_is_input")


def _same_file_identity(path, identity):
    if identity is None:
        return False
    try:
        stat = path.stat(follow_symlinks=False)
    except OSError:
        return False
    return (getattr(stat, "st_dev", None), getattr(stat, "st_ino", None)) == identity


def write_exclusive_bytes(path, payload_bytes, *, opener=None):
    """Write exact verified bytes once; preserve existing outputs and clean own partials.

    opener is an optional test seam and must implement exclusive binary open.
    Cleanup checks created-file identity before unlinking a target.
    """
    if type(payload_bytes) is not bytes or not payload_bytes:
        raise ContractError("invalid_candidate_bytes")
    try:
        target = Path(path)
    except (TypeError, ValueError):
        raise ContractError("invalid_output_path") from None
    open_file = opener or (lambda destination, mode: destination.open(mode))
    try:
        stream = open_file(target, "xb")
    except FileExistsError:
        raise ContractError("output_exists") from None
    except (OSError, ValueError):
        raise ContractError("output_open_error") from None

    failed = False
    identity = None
    try:
        stat = os.fstat(stream.fileno())
        identity = (getattr(stat, "st_dev", None), getattr(stat, "st_ino", None))
        view = memoryview(payload_bytes)
        offset = 0
        while offset < len(view):
            written = stream.write(view[offset:])
            if type(written) is not int or written <= 0:
                raise OSError
            offset += written
        flush = getattr(stream, "flush", None)
        if callable(flush):
            flush()
        stream.close()
    except BaseException:
        failed = True
        try:
            stream.close()
        except BaseException:
            pass
        if _same_file_identity(target, identity):
            try:
                target.unlink()
            except OSError:
                pass
    if failed:
        raise ContractError("output_write_error") from None
    return target
