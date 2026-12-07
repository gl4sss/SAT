"""통신 제한 점검 (NFR-02, NFR-07, AC-10).

세 가지를 한다.

1. 대상에서 서버 주소를 뽑아 목록으로 둔다. 이 주소들로는 어떤 통신도 하지 않는다. 이름을
   IP로 바꾸는 조회도 하지 않는다.
2. 실행하는 동안 이 프로세스와 그 자식들이 연 연결의 상대를 기록한다.
3. 기록한 상대, 그리고 사용자가 따로 받아 둔 DNS 질의 기록을 1의 목록과 대조한다.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import threading
from pathlib import Path

from sat.extract.base import EXTRACTED_DIR, write_artifact
from sat.project import EVIDENCE_DIR, Project

HOSTS_JSON = f"{EXTRACTED_DIR}/hosts.json"
META_LOG = "network_log"
META_CHECK = "network_check"
# 시스템이 스스로 통신하는 상대 (NFR-07). 대상의 목록과 겹치면 가려낼 수 없다고 알린다.
ALLOWED_SUFFIXES = ("openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "osv.dev")
# 의사코드(.c), 디스어셈블리(.s), 문자열 표(.tsv)가 대상의 주소가 드러나는 곳이다.
TEXT_SUFFIXES = {
    ".c", ".s", ".h", ".tsv", ".json", ".txt", ".xml", ".js", ".cs", ".html", ".properties",
}  # fmt: skip
MAX_FILE_BYTES = 8 * 1024 * 1024

_URL_HOST = re.compile(
    r"[A-Za-z][A-Za-z0-9+.\-]{1,15}://(?:[^\s/@\"'<>]*@)?([A-Za-z0-9.\-]{3,253})"
)
_NAME = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
_DNS_QUERY = re.compile(
    r"\b(?:A|AAAA|HTTPS|SVCB|CNAME|TXT|SRV|PTR)\?\s+([A-Za-z0-9._\-]+?)\.?(?=[\s,]|$)"
)
_LSOF_PEER = re.compile(r"->(\[[0-9a-fA-F:]+\]|[0-9.]+):(\d+)")


# ---------------------------------------------------------------- 대상의 서버 주소


def normalize_host(text: str) -> str | None:
    """서버 주소로 볼 수 있으면 다듬은 꼴을, 아니면 None을 돌려준다."""
    host = text.strip().strip(".").lower()
    try:
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        pass
    return host if _NAME.match(host) else None


def hosts_in_text(text: str) -> list[str]:
    found = []
    for match in _URL_HOST.finditer(text):
        host = normalize_host(match.group(1))
        if host is not None:
            found.append(host)
    return found


def extract_hosts(project: Project) -> dict:
    """추출 산출물의 글에서 서버 주소를 뽑아 `extracted/hosts.json`에 쓴다.

    읽기만 한다. 뽑은 주소로 접속하지 않으며 이름을 조회하지도 않는다 (P-8).
    """
    evidence = project.directory / EVIDENCE_DIR
    root = evidence / EXTRACTED_DIR
    hosts: dict[str, dict] = {}
    files = 0
    if root.is_dir():
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in TEXT_SUFFIXES:
                continue
            relative = path.relative_to(evidence).as_posix()
            if relative == HOSTS_JSON or path.stat().st_size > MAX_FILE_BYTES:
                continue
            files += 1
            text = path.read_text(encoding="utf-8", errors="replace")
            if "://" not in text:
                continue
            for number, line in enumerate(text.split("\n"), start=1):
                if "://" not in line:
                    continue
                for host in hosts_in_text(line):
                    entry = hosts.setdefault(host, {"host": host, "count": 0, "example": None})
                    entry["count"] += 1
                    entry["example"] = entry["example"] or f"{relative}:{number}"
    result = {"files_read": files, "hosts": [hosts[name] for name in sorted(hosts)]}
    data = (json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()
    write_artifact(evidence / HOSTS_JSON, data)
    project.store.record_artifact(HOSTS_JSON, hashlib.sha256(data).hexdigest(), "sat", "hosts")
    return result


def load_hosts(project: Project) -> dict | None:
    path = project.directory / EVIDENCE_DIR / HOSTS_JSON
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


# ---------------------------------------------------------------- 실행 중의 연결 기록


def parse_lsof(output: str) -> set[tuple[str, str, int]]:
    """`lsof -nP -i`의 출력에서 (프로세스 이름, 상대 주소, 포트)를 읽는다."""
    peers = set()
    for line in output.splitlines()[1:]:
        match = _LSOF_PEER.search(line)
        if match is None:
            continue
        address = match.group(1).strip("[]")
        try:
            if ipaddress.ip_address(address).is_loopback:
                continue  # 이 기기 안의 통신 (로컬 도구)
        except ValueError:
            continue
        peers.add((line.split(None, 1)[0], address, int(match.group(2))))
    return peers


def descendants(root: int) -> list[int]:
    """이 프로세스와 그 자손의 PID. 워커는 다른 프로세스 묶음으로 뜨므로 계보로 찾는다."""
    done = subprocess.run(
        ["ps", "-axo", "pid=,ppid="], capture_output=True, text=True, check=False, timeout=20
    )
    children_of: dict[int, list[int]] = {}
    for line in done.stdout.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
            children_of.setdefault(int(parts[1]), []).append(int(parts[0]))
    found, stack = [root], [root]
    while stack:
        for child in children_of.get(stack.pop(), []):
            if child not in found:
                found.append(child)
                stack.append(child)
    return found


def _lsof(root: int) -> str:
    pids = ",".join(str(pid) for pid in descendants(root))
    done = subprocess.run(
        ["lsof", "-nP", "-i", "-a", "-p", pids],
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    return done.stdout


class ConnectionMonitor:
    """실행하는 동안 이 프로세스와 그 자손이 연 연결의 상대를 주기적으로 적는다.

    짧게 열렸다 닫힌 연결은 놓칠 수 있다. 저장소는 건드리지 않고, 끝난 뒤에 호출한 쪽이
    `flush`로 기록한다.
    """

    def __init__(self, *, interval: float = 3.0, lister=_lsof, root: int | None = None) -> None:
        self.interval = interval
        self._lister = lister
        self._root = os.getpid() if root is None else root
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.peers: dict[tuple[str, str, int], int] = {}
        self.samples = 0
        self.available = shutil.which("lsof") is not None or lister is not _lsof

    def sample(self) -> None:
        try:
            found = parse_lsof(self._lister(self._root))
        except (OSError, subprocess.SubprocessError):
            return
        self.samples += 1
        for peer in found:
            self.peers[peer] = self.peers.get(peer, 0) + 1

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            self.sample()

    def __enter__(self) -> ConnectionMonitor:
        if self.available:
            self._thread = threading.Thread(target=self._loop, name="sat-netmon", daemon=True)
            self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=self.interval + 25)
            self.sample()

    def flush(self, project: Project) -> None:
        """이번 실행에서 본 상대를 프로젝트의 기록에 더한다."""
        log = project.store.get_meta(META_LOG, {"samples": 0, "peers": {}})
        log["samples"] += self.samples
        for (process, address, port), count in sorted(self.peers.items()):
            key = f"{process} {address}:{port}"
            log["peers"][key] = log["peers"].get(key, 0) + count
        project.store.set_meta(META_LOG, log)


# ---------------------------------------------------------------- 대조


def names_in_dns_log(text: str) -> set[str]:
    """`tcpdump port 53` 같은 DNS 질의 기록에서 질의한 이름을 읽는다."""
    names = set()
    for match in _DNS_QUERY.finditer(text):
        host = normalize_host(match.group(1))
        if host is not None:
            names.add(host)
    return names


def _allowed(host: str) -> bool:
    return any(host == suffix or host.endswith("." + suffix) for suffix in ALLOWED_SUFFIXES)


def _matches(name: str, host: str) -> bool:
    return name == host or name.endswith("." + host)


def netcheck(project: Project, dns_log: Path | None = None) -> dict:
    """기록한 통신 상대를 대상의 서버 주소 목록과 대조한다 (AC-10)."""
    hosts = extract_hosts(project)
    app_hosts = [entry["host"] for entry in hosts["hosts"]]
    log = project.store.get_meta(META_LOG, {"samples": 0, "peers": {}})
    violations: list[str] = []
    ambiguous: list[str] = []

    # 실행 중에 본 연결의 상대. 이름을 조회하지 않으므로 주소가 그대로 적힌 것만 대조된다.
    observed = sorted(log["peers"])
    literal = {host for host in app_hosts if not _NAME.match(host)}
    for key in observed:
        address = key.rsplit(" ", 1)[1].rsplit(":", 1)[0]
        if address in literal:
            violations.append(f"대상에 적힌 주소로 연결이 있었다: {key}")

    queried: list[str] = []
    others: list[str] = []
    if dns_log is not None:
        queried = sorted(names_in_dns_log(Path(dns_log).read_text("utf-8", "replace")))
        for name in queried:
            hit = next((host for host in app_hosts if _matches(name, host)), None)
            if hit is None:
                if not _allowed(name):
                    others.append(name)
            elif _allowed(name):
                ambiguous.append(f"{name} (대상의 목록에도 있고 시스템이 쓰는 상대이기도 하다)")
            else:
                violations.append(f"대상의 서버 이름을 조회한 기록이 있다: {name}")
    result = {
        "app_hosts": len(app_hosts),
        "samples": log["samples"],
        "observed": observed,
        "dns_log": str(Path(dns_log).name) if dns_log else None,
        "queried_names": len(queried),
        "other_names": others,
        "ambiguous": ambiguous,
        "violations": violations,
        "checked_at": project.store.now(),
    }
    project.store.set_meta(META_CHECK, result)
    project.store.log_event("network_checked", {"violations": len(violations)})
    return result
