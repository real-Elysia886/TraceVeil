from importlib.machinery import ExtensionFileLoader
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path

MODULE_NAME = "traceveil_rust_jsonl_probe"


def load_probe():
    release_dir = Path(__file__).with_name("target") / "release"
    candidates = (
        release_dir / f"{MODULE_NAME}.dll",
        release_dir / f"{MODULE_NAME}.pyd",
        release_dir / f"lib{MODULE_NAME}.dylib",
        release_dir / f"lib{MODULE_NAME}.so",
        *release_dir.glob(f"{MODULE_NAME}*.so"),
        *release_dir.glob(f"{MODULE_NAME}*.pyd"),
    )
    path = next((candidate for candidate in candidates if candidate.is_file()), None)
    if path is None:
        raise FileNotFoundError(
            f"Rust probe library not found in {release_dir}; build it with cargo"
        )
    loader = ExtensionFileLoader(MODULE_NAME, str(path))
    spec = spec_from_file_location(MODULE_NAME, path, loader=loader)
    if spec is None:
        raise ImportError(f"cannot load Rust probe library from {path}")
    module = module_from_spec(spec)
    loader.exec_module(module)
    return module


if __name__ == "__main__":
    probe = load_probe()
    sample = '{"status":504,"request_id":"traceveil-probe"}\n'
    aggregate = probe.parse_request_jsonl(sample)
    objects = probe.parse_sources_to_python([sample])
    matches = probe.match_pattern_indices_batch(["traceveil-probe"], [sample, "clean"])
    if aggregate[0] != 1 or aggregate[1] != 1:
        raise SystemExit("rust aggregate smoke mismatch")
    if objects != [[{"status": 504, "request_id": "traceveil-probe"}]]:
        raise SystemExit("rust object parse smoke mismatch")
    if matches != [[0], []]:
        raise SystemExit("rust batch matcher smoke mismatch")
    print(json.dumps({
        "module_path": str(Path(probe.__file__).resolve()),
        "probe_version": "0.1.0",
        "native_calls": 3,
        "aggregate": aggregate,
        "object_rows": len(objects[0]),
        "match_indices": matches,
    }, sort_keys=True))
