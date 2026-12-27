"""Test both clients against loopback HTTPS and check binary handoffs in both directions."""
import csv
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

from mock_server import run_suite

ROOT = Path(__file__).resolve().parents[1]
RUST = ROOT / "rust"
CS = ROOT / "dotnet" / "Craft.Fsshttp.Tests"


def run(*command, cwd=ROOT):
    subprocess.run(command, cwd=cwd, check=True)


def main():
    run("cargo", "fmt", "--check", cwd=RUST)
    run("cargo", "clippy", "--locked", "--all-targets", "--", "-D", "warnings", cwd=RUST)
    run("cargo", "test", "--locked", "--no-default-features", cwd=RUST)
    run_suite("cargo", "test", "--locked", cwd=RUST)
    run("cargo", "build", "--locked", "--example", "roundtrip", cwd=RUST)
    run_suite("dotnet", "run", "--project", CS, "-c", "Release", cwd=ROOT)
    run("dotnet", "pack", "dotnet/Craft.Fsshttp", "-c", "Release", "--no-build",
        "-o", "artifacts")
    target = Path(os.environ.get("CARGO_TARGET_DIR", "target"))
    exe = "roundtrip.exe" if os.name == "nt" else "roundtrip"
    rust = [RUST / target / "debug" / "examples" / exe]
    dotnet = ["dotnet", CS / "bin/Release/net8.0/Craft.Fsshttp.Tests.dll", "roundtrip"]
    with tempfile.TemporaryDirectory() as work, (ROOT / "fixtures/manifest.tsv").open() as manifest:
        a, b, c = [Path(work) / name for name in ("in.bin", "middle.bin", "out.bin")]
        count = 0
        for row in csv.DictReader(manifest, delimiter="\t"):
            raw = bytes.fromhex(row["hex"])
            if hashlib.sha256(raw).hexdigest() != row["sha256"]:
                raise ValueError(f"Bad fixture digest for {row['case']}")
            if row["expected"] != "accept":
                continue
            for first, second in [(rust, dotnet), (dotnet, rust)]:
                a.write_bytes(raw)
                run(*first, a, b)
                run(*second, b, c)
                if raw != b.read_bytes() or raw != c.read_bytes():
                    raise ValueError(f"Byte mismatch for {row['case']}")
                b.unlink()
                c.unlink()
                count += 1
        print(f"Passed {count} cross-language binary handoffs.")


if __name__ == "__main__":
    main()
