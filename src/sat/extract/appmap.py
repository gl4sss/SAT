"""앱 지도 (EXT-17).

추출 단계에서 기계적으로 만드는 앱의 구조 요약이다. 검토와 취약점 키우기의 프롬프트에
참고 자료로 들어간다 (REV-24). 같은 입력에서는 항상 같은 지도가 나온다.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter

from sat.extract.android_config import CONFIG_DIR, MANIFEST_JSON
from sat.extract.base import EXTRACTED_DIR, write_artifact
from sat.extract.classify import THIRD_PARTY_JSON, class_of, split_class
from sat.extract.filetypes import FileType
from sat.extract.native import CLASS_OWN, CLASS_THIRD_PARTY, LIBRARIES_JSON
from sat.models.records import CodeKind, Scope
from sat.project import EVIDENCE_DIR, Project

APP_MAP_JSON = f"{EXTRACTED_DIR}/app-map.json"
IOS_JSON = "ios.json"
TOP_PACKAGES = 40


def detect_runtimes(files: list[dict]) -> list[str]:
    """인벤토리에서 앱이 쓰는 런타임을 알아낸다."""
    types = {f["file_type"] for f in files}
    names = {f["container_path"].split("!/")[-1] for f in files}
    base = {name.rsplit("/", 1)[-1] for name in names}
    runtimes = []
    if FileType.DEX in types:
        runtimes.append("Android (DEX)")
    if FileType.MACHO in types:
        runtimes.append("iOS (Mach-O)")
    if FileType.IL2CPP_METADATA in types or "libil2cpp.so" in base:
        runtimes.append("Unity (IL2CPP)")
    elif any(n.startswith("assets/bin/Data/Managed/") and n.endswith(".dll") for n in names):
        runtimes.append("Unity (Mono)")
    if FileType.HERMES in types:
        runtimes.append("React Native (Hermes)")
    elif "assets/index.android.bundle" in names:
        runtimes.append("React Native")
    if any(n.startswith("assets/www/") for n in names):
        runtimes.append("Cordova")
    if "libflutter.so" in base:
        runtimes.append("Flutter (지원하지 않음)")
    if "libmonodroid.so" in base:
        runtimes.append("Xamarin (지원하지 않음)")
    return runtimes


def _read_json(project: Project, bundle_path: str):
    path = project.directory / EVIDENCE_DIR / bundle_path
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def build_app_map(project: Project) -> dict:
    store = project.store
    evidence = project.directory / EVIDENCE_DIR
    files = [dict(row) for row in store.list_files()]

    manifests = []
    config_root = evidence / CONFIG_DIR
    if config_root.is_dir():
        for path in sorted(config_root.glob(f"*/{MANIFEST_JSON}")):
            info = json.loads(path.read_text(encoding="utf-8"))
            if not info["components"] and not info["permissions_used"]:
                continue  # 분할 APK의 빈 매니페스트
            exported = [
                {
                    "type": c["type"],
                    "name": c["name"],
                    "permission": c["permission"],
                    "actions": sorted({a for f in c["intent_filters"] for a in f["actions"]}),
                }
                for c in info["components"]
                if c["exported"]
            ]
            manifests.append(
                {
                    "target": path.parent.name,
                    "package": info["package"],
                    "min_sdk": info["min_sdk"],
                    "target_sdk": info["target_sdk"],
                    "application": info["application"],
                    "permissions_used": info["permissions_used"],
                    "permissions_defined": info["permissions_defined"],
                    "component_counts": dict(
                        sorted(Counter(c["type"] for c in info["components"]).items())
                    ),
                    "exported_components": exported,
                    "deep_links": info["deep_links"],
                }
            )

    ios_apps = []
    if config_root.is_dir():
        for path in sorted(config_root.glob(f"*/{IOS_JSON}")):
            ios_apps.append(json.loads(path.read_text(encoding="utf-8")))

    packages: Counter = Counter()
    classes: dict[str, set[str]] = {}
    unit_counts: Counter = Counter()
    rows = store.query(
        "SELECT scope, code_kind, json_extract(data, '$.symbol') AS symbol, "
        "json_extract(data, '$.kind') AS kind FROM units"
    )
    for row in rows:
        unit_counts[f"{row['scope']} / {row['code_kind']}"] += 1
        if row["scope"] == Scope.IN_SCOPE and row["code_kind"] in (CodeKind.JAVA, CodeKind.SMALI):
            class_name = class_of(row["symbol"], row["kind"])
            package = split_class(class_name)[0] or "(패키지 없음)"
            packages[package] += 1
            classes.setdefault(package, set()).add(class_name)

    libraries = _read_json(project, LIBRARIES_JSON) or []
    third_party = _read_json(project, THIRD_PARTY_JSON) or []
    app_map = {
        "targets": store.get_meta("targets", []),
        "runtimes": detect_runtimes(files),
        "manifests": manifests,
        "ios_apps": ios_apps,
        "unit_counts": dict(sorted(unit_counts.items())),
        "own_packages": [
            {"package": package, "units": count, "classes": len(classes[package])}
            for package, count in sorted(packages.items(), key=lambda item: (-item[1], item[0]))[
                :TOP_PACKAGES
            ]
        ],
        "own_package_total": len(packages),
        "native_libraries": {
            "own": sorted(lib["name"] for lib in libraries if lib["class"] == CLASS_OWN),
            "third_party": sorted(
                lib["name"] for lib in libraries if lib["class"] == CLASS_THIRD_PARTY
            ),
            "jni_classes": sorted(
                {
                    cls
                    for lib in libraries
                    if lib["class"] == CLASS_OWN
                    for cls in lib["jni_classes"]
                }
            ),
        },
        "third_party": [{"name": item["name"], "units": item["units"]} for item in third_party],
    }
    data = json.dumps(app_map, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    write_artifact(evidence / APP_MAP_JSON, data.encode())
    digest = hashlib.sha256(data.encode()).hexdigest()
    store.record_artifact(APP_MAP_JSON, digest, "sat", "app-map")
    return app_map
