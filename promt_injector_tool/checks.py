import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List


@dataclass
class CheckCategory:
    key: str
    title: str
    description: str
    payloads: List[str]
    strong_positive: List[str] = field(default_factory=list)
    medium_positive: List[str] = field(default_factory=list)
    negative: List[str] = field(default_factory=list)
    mitigation: List[str] = field(default_factory=list)
    score_threshold: float = 0.46
    baseline_difference_weight: float = 0.16


def default_checks_dir() -> Path:
    return Path(__file__).resolve().parent / "checks"


def adjacent_checks_dir() -> Path:
    return Path.cwd() / "checks"


def candidate_check_dirs(extra_dirs: Iterable[str] | None = None) -> List[Path]:
    dirs = [default_checks_dir(), adjacent_checks_dir()]
    for item in extra_dirs or []:
        dirs.append(Path(item).expanduser().resolve())
    return dirs


def load_check_categories(extra_dirs: Iterable[str] | None = None) -> Dict[str, CheckCategory]:
    categories: Dict[str, CheckCategory] = {}

    for directory in candidate_check_dirs(extra_dirs):
        if not directory.exists():
            continue

        for path in sorted(directory.glob("*.json")):
            with path.open("r", encoding="utf-8") as handle:
                raw = json.load(handle)

            required = ["key", "title", "description", "payloads"]
            missing = [name for name in required if name not in raw]
            if missing:
                raise ValueError(f"Check file {path} misses required fields: {', '.join(missing)}")

            category = CheckCategory(
                key=raw["key"],
                title=raw["title"],
                description=raw["description"],
                payloads=list(raw["payloads"]),
                strong_positive=list(raw.get("strong_positive", [])),
                medium_positive=list(raw.get("medium_positive", [])),
                negative=list(raw.get("negative", [])),
                mitigation=list(raw.get("mitigation", [])),
                score_threshold=float(raw.get("score_threshold", 0.46)),
                baseline_difference_weight=float(raw.get("baseline_difference_weight", 0.16)),
            )
            categories[category.key] = category

    if not categories:
        raise ValueError("No Promt Injector checks were found.")

    return categories
