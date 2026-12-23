from importlib.machinery import ExtensionFileLoader
from importlib.util import module_from_spec, spec_from_file_location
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
    print(load_probe().parse_request_jsonl('{"status":504,"request_id":"x"}\n'))
