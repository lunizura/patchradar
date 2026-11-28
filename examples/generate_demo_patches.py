from __future__ import annotations

from pathlib import Path

from patchradar.synthetic_patches import make_demo_patch_pairs


def main() -> None:
    out_dir = Path(__file__).resolve().parent / "samples"
    out_dir.mkdir(parents=True, exist_ok=True)

    pairs = make_demo_patch_pairs()
    codec_v1, codec_v2 = pairs["codec"]
    daemon_v1, daemon_v2 = pairs["daemon"]

    files = {
        "codec_v1.dll": codec_v1,
        "codec_v2.dll": codec_v2,
        "daemon_v1.elf": daemon_v1,
        "daemon_v2.elf": daemon_v2,
    }
    for fname, blob in files.items():
        target = out_dir / fname
        target.write_bytes(blob)
        print(f"Generated {target} ({len(blob)} bytes)")


if __name__ == "__main__":
    main()
