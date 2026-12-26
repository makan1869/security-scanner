"""Prints the findings of a SARIF report from the scan task, sorted by rule and location."""

import collections
import json
import sys


def main(path: str) -> None:
    with open(path, encoding="utf-8") as file:
        results = json.load(file)["runs"][0]["results"]
    counts = collections.Counter(r["ruleId"].split(".")[-1] for r in results)
    print(f"{len(results)} findings")
    for rule, count in counts.most_common():
        print(f"{count:4} {rule}")
    print()
    rows = []
    for result in results:
        location = result["locations"][0]["physicalLocation"]
        rows.append(
            (
                result["ruleId"].split(".")[-1],
                location["artifactLocation"]["uri"],
                location["region"]["startLine"],
                result["message"]["text"],
            )
        )
    for rule, uri, line, message in sorted(rows):
        print(f"{rule}\t{uri}:{line}\t{message[:100]}")


if __name__ == "__main__":
    main(sys.argv[1])
