"""Create the lab's random tokens. Safe to run again: it keeps what exists.

Each service gets only the tokens it needs. The files are git-ignored and never printed.
"""

import secrets
from pathlib import Path

RUNS = Path(__file__).parent / "runs"
HOLDERS = {
    "proxy.keys": ["PROXY_TOKEN", "GATE_KEY"],
    "runner.keys": ["RUNNER_TOKEN"],
    "target.keys": ["FLAG_KEY"],
    "controller.keys": ["PROXY_TOKEN", "RUNNER_TOKEN", "FLAG_KEY"],
}


def main() -> None:
    (RUNS / "secrets").mkdir(parents=True, exist_ok=True)
    if all((RUNS / "secrets" / name).exists() for name in HOLDERS):
        print("lab tokens already exist")
        return
    names = {name for wanted in HOLDERS.values() for name in wanted}
    values = {name: secrets.token_hex(24) for name in sorted(names)}
    for file_name, wanted in HOLDERS.items():
        path = RUNS / "secrets" / file_name
        path.touch(mode=0o600)
        path.write_text("".join(f"{name}={values[name]}\n" for name in wanted))
    print(f"wrote {len(HOLDERS)} token files")


if __name__ == "__main__":
    main()
