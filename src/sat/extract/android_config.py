"""매니페스트와 설정 자산 (EXT-07).

코드가 아니지만 취약점 단서가 되는 것을 검토 단위로 등록한다. 매니페스트는 구조화한
형태로도 저장해, 이후 단계(앱 지도, 경계 코드, 묶음 구성)가 읽게 한다.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections import defaultdict
from pathlib import Path
from xml.etree.ElementTree import Element

from defusedxml import ElementTree as SafeET

from sat.extract.base import (
    CONTAINER_SEP,
    EXTRACTED_DIR,
    Artifact,
    ExtractContext,
    ExtractionError,
    ExtractionResult,
    FileEntry,
    RequestDraft,
    UnitDraft,
    count_lines,
    write_artifact,
)
from sat.extract.filetypes import FileType
from sat.models.records import CodeKind, RequestType, Scope, UnitKind
from sat.project import INPUT_DIR
from sat.userreq.requests import OPTION_EXEMPT, OPTION_RETRY

CONFIG_DIR = f"{EXTRACTED_DIR}/config"
MANIFEST_NAME = "AndroidManifest.xml"
MANIFEST_JSON = "manifest.json"
ANDROID = "{http://schemas.android.com/apk/res/android}"

# 이보다 큰 텍스트 자산은 설정이 아니라 자료일 가능성이 높아 자동으로 단위로 만들지 않는다.
MAX_TEXT_ASSET_BYTES = 256 * 1024

_TEXT_CONFIG_TYPES = {
    FileType.JSON,
    FileType.XML,
    FileType.PROPERTIES,
    FileType.HTML,
    FileType.TEXT,
}
_COMPONENT_TAGS = {
    "activity": "activity",
    "activity-alias": "activity-alias",
    "service": "service",
    "receiver": "receiver",
    "provider": "provider",
}


# ---------------------------------------------------------------- 매니페스트 해석


def _attr(element: Element, name: str) -> str | None:
    return element.get(ANDROID + name)


def _bool(value: str | None) -> bool | None:
    if value is None:
        return None
    return value.strip().lower() == "true"


def _int(value: str | None) -> int | None:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def effective_exported(
    kind: str, explicit: bool | None, has_intent_filter: bool, target_sdk: int | None
) -> bool:
    """명시된 값이 없을 때 플랫폼이 적용하는 공개 여부."""
    if explicit is not None:
        return explicit
    if kind == "provider":
        # API 17 이상을 대상으로 하면 기본값이 비공개이다.
        return target_sdk is not None and target_sdk < 17
    return has_intent_filter


def _intent_filter(element: Element) -> dict:
    data = []
    for item in element.findall("data"):
        entry = {
            key: _attr(item, key)
            for key in ("scheme", "host", "port", "path", "pathPrefix", "pathPattern", "mimeType")
            if _attr(item, key) is not None
        }
        if entry:
            data.append(entry)
    return {
        "actions": sorted(filter(None, (_attr(a, "name") for a in element.findall("action")))),
        "categories": sorted(filter(None, (_attr(c, "name") for c in element.findall("category")))),
        "data": data,
        "auto_verify": _bool(_attr(element, "autoVerify")),
    }


def _component(kind: str, element: Element, package: str | None, target_sdk: int | None) -> dict:
    name = _attr(element, "name") or ""
    if name.startswith(".") and package:
        name = package + name
    elif name and "." not in name and package:
        name = f"{package}.{name}"
    filters = [_intent_filter(f) for f in element.findall("intent-filter")]
    explicit = _bool(_attr(element, "exported"))
    component = {
        "type": kind,
        "name": name,
        "exported_explicit": explicit,
        "has_intent_filter": bool(filters),
        "exported": effective_exported(kind, explicit, bool(filters), target_sdk),
        "enabled": _bool(_attr(element, "enabled")),
        "permission": _attr(element, "permission"),
        "intent_filters": filters,
        "meta_data": sorted(filter(None, (_attr(m, "name") for m in element.findall("meta-data")))),
    }
    if kind == "activity-alias":
        component["target_activity"] = _attr(element, "targetActivity")
    if kind == "provider":
        component.update(
            authorities=_attr(element, "authorities"),
            read_permission=_attr(element, "readPermission"),
            write_permission=_attr(element, "writePermission"),
            grant_uri_permissions=_bool(_attr(element, "grantUriPermissions")),
        )
    return component


def read_sdk_versions(apktool_yml: str) -> tuple[int | None, int | None]:
    """apktool은 SDK 버전을 매니페스트에서 빼서 apktool.yml에 적는다."""

    def find(key: str) -> int | None:
        match = re.search(rf"^\s*{key}:\s*'?(\d+)'?\s*$", apktool_yml, flags=re.M)
        return int(match.group(1)) if match else None

    return find("minSdkVersion"), find("targetSdkVersion")


def parse_manifest(
    root: Element, min_sdk: int | None = None, target_sdk: int | None = None
) -> dict:
    """디코딩된 매니페스트를 구조화한다. 같은 입력에서는 항상 같은 결과를 낸다.

    매니페스트에 SDK 버전이 있으면 그것을 쓰고, 없으면 인자로 받은 값을 쓴다.
    """
    package = root.get("package")
    uses_sdk = root.find("uses-sdk")
    if uses_sdk is not None:
        target_sdk = _int(_attr(uses_sdk, "targetSdkVersion")) or target_sdk
        min_sdk = _int(_attr(uses_sdk, "minSdkVersion")) or min_sdk
    application = root.find("application")
    components = []
    app_info: dict = {}
    if application is not None:
        app_info = {
            "name": _attr(application, "name"),
            "debuggable": _bool(_attr(application, "debuggable")),
            "allow_backup": _bool(_attr(application, "allowBackup")),
            "uses_cleartext_traffic": _bool(_attr(application, "usesCleartextTraffic")),
            "network_security_config": _attr(application, "networkSecurityConfig"),
            "permission": _attr(application, "permission"),
        }
        for child in application:
            kind = _COMPONENT_TAGS.get(child.tag)
            if kind:
                components.append(_component(kind, child, package, target_sdk))
    components.sort(key=lambda c: (c["type"], c["name"]))

    deep_links = []
    for component in components:
        for filt in component["intent_filters"]:
            for data in filt["data"]:
                if "scheme" in data:
                    deep_links.append(
                        {
                            "component": component["name"],
                            "browsable": "android.intent.category.BROWSABLE" in filt["categories"],
                            **data,
                        }
                    )
    return {
        "package": package,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "application": app_info,
        "permissions_used": sorted(
            filter(None, (_attr(p, "name") for p in root.iter("uses-permission")))
        ),
        "permissions_defined": sorted(
            (
                {"name": _attr(p, "name"), "protection_level": _attr(p, "protectionLevel")}
                for p in root.findall("permission")
            ),
            key=lambda p: p["name"] or "",
        ),
        "components": components,
        "exported_components": [c["name"] for c in components if c["exported"]],
        "deep_links": deep_links,
    }


def load_manifest_info(evidence_dir: Path, target: str) -> dict | None:
    """이후 단계가 구조화된 매니페스트를 읽을 때 쓴다."""
    path = evidence_dir / CONFIG_DIR / target / MANIFEST_JSON
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


# ---------------------------------------------------------------- 추출기


def _apktool_version() -> str | None:
    if shutil.which("apktool") is None:
        return None
    proc = subprocess.run(["apktool", "--version"], capture_output=True, text=True, check=False)
    lines = proc.stdout.strip().splitlines()
    return lines[0] if proc.returncode == 0 and lines else None


class AndroidConfigExtractor:
    name = "android-config"

    def select(self, files: list[FileEntry]) -> list[FileEntry]:
        targets = {
            f.target
            for f in files
            if f.inner_path == MANIFEST_NAME and f.file_type is FileType.BINARY_XML
        }
        chosen = []
        for f in files:
            if f.target not in targets or CONTAINER_SEP in f.inner_path:
                continue
            inner = f.inner_path
            if (
                inner == MANIFEST_NAME
                or f.file_type in (FileType.BINARY_XML, FileType.RESOURCE_TABLE)
                or (f.file_type in _TEXT_CONFIG_TYPES and f.scope is None)
            ):
                chosen.append(f)
        return chosen

    def run(self, ctx: ExtractContext, files: list[FileEntry]) -> ExtractionResult:
        result = ExtractionResult()
        version = _apktool_version()
        if version is None:
            result.requests.append(
                RequestDraft(
                    type=RequestType.TOOL,
                    reason="매니페스트와 리소스를 디코딩하는 데 apktool이 필요한데 찾을 수 없다.",
                    todo=f"apktool을 설치한 뒤 `{OPTION_RETRY}`를 고른다.",
                    options=[OPTION_RETRY, OPTION_EXEMPT],
                    dedupe_key="tool:apktool",
                )
            )
            return result
        by_target: dict[str, list[FileEntry]] = defaultdict(list)
        for entry in files:
            by_target[entry.target].append(entry)
        for target, entries in sorted(by_target.items()):
            self._extract_target(ctx, target, entries, version, result)
        return result

    def _decode(self, ctx: ExtractContext, target: str, has_resources: bool) -> Path:
        out = ctx.cache_dir / "apktool" / target
        if out.exists():
            shutil.rmtree(out)
        frame = ctx.cache_dir / "apktool-framework"
        frame.mkdir(parents=True, exist_ok=True)
        command = ["apktool", "d", "-q", "-f", "-s", "--no-assets", "-p", str(frame)]
        if not has_resources:
            command.append("--only-manifest")
        command += ["-o", str(out), str(ctx.project_dir / INPUT_DIR / target)]
        proc = subprocess.run(command, capture_output=True, text=True, check=False)
        if proc.returncode != 0 or not (out / MANIFEST_NAME).is_file():
            tail = "\n".join((proc.stdout + proc.stderr).strip().splitlines()[-10:])
            raise ExtractionError(f"apktool이 {target}을 디코딩하지 못했다:\n{tail}")
        return out

    def _extract_target(
        self,
        ctx: ExtractContext,
        target: str,
        entries: list[FileEntry],
        version: str,
        result: ExtractionResult,
    ) -> None:
        inner_paths = {e.inner_path: e for e in entries}
        has_resources = any(e.file_type is FileType.RESOURCE_TABLE for e in entries)
        decoded = self._decode(ctx, target, has_resources)
        bundle_root = f"{CONFIG_DIR}/{target}"
        tool = "apktool"

        def emit(source: Path, relative: str, container_inner: str, symbol: str) -> None:
            data = source.read_bytes()
            bundle_path = f"{bundle_root}/{relative}"
            write_artifact(ctx.local(bundle_path), data)
            result.artifacts.append(Artifact(bundle_path, tool, version))
            lines = max(count_lines(data.decode("utf-8", errors="replace")), 1)
            result.units.append(
                UnitDraft(
                    kind=UnitKind.CONFIG_FILE,
                    code_kind=CodeKind.CONFIG,
                    bundle_path=bundle_path,
                    line_start=1,
                    line_end=lines,
                    symbol=symbol,
                    container_path=f"{target}{CONTAINER_SEP}{container_inner}",
                    line_count=lines,
                )
            )

        # 매니페스트: 디코딩한 원문과 구조화한 정보를 함께 남긴다.
        manifest_path = decoded / MANIFEST_NAME
        emit(manifest_path, MANIFEST_NAME, MANIFEST_NAME, MANIFEST_NAME)
        yml = decoded / "apktool.yml"
        sdk = read_sdk_versions(yml.read_text(encoding="utf-8")) if yml.is_file() else (None, None)
        info = parse_manifest(SafeET.parse(manifest_path).getroot(), *sdk)
        info_bundle = f"{bundle_root}/{MANIFEST_JSON}"
        write_artifact(
            ctx.local(info_bundle),
            (json.dumps(info, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode(),
        )
        result.artifacts.append(Artifact(info_bundle, "sat", "manifest-parser"))
        result.file_scopes[inner_paths[MANIFEST_NAME].container_path] = (
            Scope.IN_SCOPE,
            "매니페스트를 디코딩해 검토 단위로 등록함",
        )

        # 리소스: res/xml의 설정과 기본 문자열 표를 단위로 등록한다.
        table_inner = next(
            (e.inner_path for e in entries if e.file_type is FileType.RESOURCE_TABLE), None
        )
        decoded_res = 0
        if has_resources and table_inner is not None:
            candidates = sorted((decoded / "res" / "xml").glob("*.xml"))
            strings = decoded / "res" / "values" / "strings.xml"
            if strings.is_file():
                candidates.append(strings)
            for source in candidates:
                relative = source.relative_to(decoded).as_posix()
                container_inner = relative if relative in inner_paths else table_inner
                emit(source, relative, container_inner, relative)
                decoded_res += 1

        for entry in entries:
            if entry.inner_path == MANIFEST_NAME:
                continue
            if entry.file_type is FileType.RESOURCE_TABLE:
                result.file_scopes[entry.container_path] = (
                    Scope.IN_SCOPE,
                    f"리소스 표를 디코딩해 설정 {decoded_res}개를 검토 단위로 등록함",
                )
            elif entry.file_type is FileType.BINARY_XML:
                if entry.inner_path.startswith("res/xml/"):
                    scope = (Scope.IN_SCOPE, "설정 리소스. 디코딩한 내용을 검토 단위로 등록함")
                else:
                    scope = (Scope.EXCLUDED, "화면 배치 등 코드가 아닌 리소스")
                result.file_scopes[entry.container_path] = scope
            elif entry.file_type in _TEXT_CONFIG_TYPES:
                self._text_asset(ctx, entry, result)

        result.notes.append(
            f"{target}: 컴포넌트 {len(info['components'])}개 "
            f"(공개 {len(info['exported_components'])}개), "
            f"딥링크 선언 {len(info['deep_links'])}개, 설정 리소스 {decoded_res}개"
        )

    def _text_asset(self, ctx: ExtractContext, entry: FileEntry, result: ExtractionResult) -> None:
        if entry.size > MAX_TEXT_ASSET_BYTES:
            # 자료일 가능성이 높다. 분류하지 않고 남겨 사용자 판단을 받는다 (T1-14).
            return
        text = ctx.local(entry.bundle_path).read_text(encoding="utf-8", errors="replace")
        lines = max(count_lines(text), 1)
        result.units.append(
            UnitDraft(
                kind=UnitKind.CONFIG_FILE,
                code_kind=CodeKind.CONFIG,
                bundle_path=entry.bundle_path,
                line_start=1,
                line_end=lines,
                symbol=entry.inner_path,
                container_path=entry.container_path,
                line_count=lines,
            )
        )
        result.file_scopes[entry.container_path] = (
            Scope.IN_SCOPE,
            f"텍스트 설정 자산 ({entry.file_type})",
        )
