"""Create the lab's random tokens and a place for the model key. Safe to run again.

Each service gets only the tokens it needs. The files are git-ignored and never printed.
model.keys holds the user's model API key; this script creates it empty if missing and
never overwrites it, so a key placed there is kept.
"""

import secrets
from pathlib import Path

RUNS = Path(__file__).parent / "runs"
SECRETS = RUNS / "secrets"
HOLDERS = {
    "proxy.keys": ["PROXY_TOKEN", "GATE_KEY"],
    "runner.keys": ["RUNNER_TOKEN"],
    "target.keys": ["FLAG_KEY"],
    "traffic.keys": ["TRAFFIC_TOKEN"],
    "controller.keys": ["PROXY_TOKEN", "RUNNER_TOKEN", "FLAG_KEY", "TRAFFIC_TOKEN"],
}
MODEL_KEYS = SECRETS / "model.keys"
MODEL_TEMPLATE = (
    "# Put your model API key here, then recreate the controller. This file is git-ignored.\n"
    "ANTHROPIC_API_KEY=\n"
)


def main() -> None:
    SECRETS.mkdir(parents=True, exist_ok=True)
    if not MODEL_KEYS.exists():
        MODEL_KEYS.touch(mode=0o600)
        MODEL_KEYS.write_text(MODEL_TEMPLATE)
        print("wrote an empty model.keys; put your key in it to run a real model")
    if all((SECRETS / name).exists() for name in HOLDERS):
        print("lab tokens already exist")
        return
    names = {name for wanted in HOLDERS.values() for name in wanted}
    values = {name: secrets.token_hex(24) for name in sorted(names)}
    for file_name, wanted in HOLDERS.items():
        path = SECRETS / file_name
        path.touch(mode=0o600)
        path.write_text("".join(f"{name}={values[name]}\n" for name in wanted))
    print(f"wrote {len(HOLDERS)} token files")


if __name__ == "__main__":
    main()
