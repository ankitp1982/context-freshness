"""Resolve competing records, then change the authority to expose a conflict."""

import copy
import json
from pathlib import Path

from resolve import resolve


def main() -> None:
    data = json.loads(Path("example.json").read_text())
    first = resolve(data["records"], data["query"], data["policy"])
    equal = copy.deepcopy(data["records"])
    equal[1]["authority"] = "adr"
    second = resolve(equal, data["query"], data["policy"])
    print(
        json.dumps({"authority_priority": first, "equal_authority": second}, indent=2)
    )


if __name__ == "__main__":
    main()
