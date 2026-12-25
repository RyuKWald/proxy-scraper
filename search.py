# -*- coding: utf-8 -*-
"""Collect public proxy candidates from maintained text/JSON feeds and HTML tables.

Python 3.6+. Dependencies are installed automatically for the active interpreter.
"""
from __future__ import print_function

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime
from html.parser import HTMLParser

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_OUTPUT = os.path.join(BASE_DIR, "proxy_scraped.txt")
DEFAULT_METADATA = os.path.join(BASE_DIR, "proxy_metadata.json")
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
)

IP_PORT_RE = re.compile(
    r"(?<![0-9])((?:[0-9]{1,3}\.){3}[0-9]{1,3})\s*:\s*([0-9]{1,5})(?![0-9])"
)
VALID_SCHEMES = set(("http", "https", "socks", "socks4", "socks5"))


def package_specifications():
    version = sys.version_info[:2]
    if version < (3, 6):
        raise RuntimeError("Требуется Python 3.6 или новее.")
    if version < (3, 7):
        return ["requests==2.27.1", "urllib3>=1.26,<1.27"]
    if version < (3, 8):
        return ["requests==2.31.0"]
    return ["requests>=2.31,<3"]


def install_packages(packages):
    print("Устанавливаю необходимые библиотеки для Python {0}...".format(sys.version.split()[0]))
    try:
        subprocess.check_call(
            [sys.executable, "-m", "pip", "--version"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        subprocess.check_call([sys.executable, "-m", "ensurepip", "--upgrade"])

    command = [sys.executable, "-m", "pip", "install", "--upgrade"] + list(packages)
    try:
        subprocess.check_call(command)
    except subprocess.CalledProcessError:
        print("Обычная установка не удалась; пробую установить пакеты для текущего пользователя...")
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install", "--upgrade", "--user"] + list(packages)
        )


def load_requests():
    try:
        import requests
        return requests
    except Exception as error:
        print("Библиотека requests отсутствует или повреждена: {0}".format(error))
        install_packages(package_specifications())
        import importlib
        importlib.invalidate_caches()
        import requests
        return requests


def valid_address(address):
    match = IP_PORT_RE.search(address or "")
    if not match:
        return None
    ip, port_text = match.group(1), match.group(2)
    try:
        octets = [int(part) for part in ip.split(".")]
        port = int(port_text)
        if len(octets) != 4 or any(value < 0 or value > 255 for value in octets):
            return None
        if port < 1 or port > 65535:
            return None
        return "{0}:{1}".format(ip, port)
    except (TypeError, ValueError):
        return None


class TableParser(HTMLParser):
    """Keep table rows/cells so markup changes do not depend on CSS class names."""
    def __init__(self):
        HTMLParser.__init__(self)
        self.rows = []
        self._row = None
        self._cell = None

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag == "tr":
            self._row = []
        elif tag in ("td", "th") and self._row is not None:
            self._cell = []

    def handle_data(self, data):
        if self._cell is not None:
            text = data.strip()
            if text:
                self._cell.append(text)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in ("td", "th") and self._cell is not None and self._row is not None:
            self._row.append(" ".join(self._cell).strip())
            self._cell = None
        elif tag == "tr" and self._row is not None:
            if self._row:
                self.rows.append(self._row)
            self._row = None
            self._cell = None


def detect_protocol(cells, default_protocol=None):
    joined = " ".join(cells).lower()
    # Prefer the most specific protocol labels first.
    for value in ("socks5", "socks4", "https", "http", "socks"):
        if re.search(r"(^|[^a-z0-9]){0}([^a-z0-9]|$)".format(value), joined):
            return value
    return default_protocol


def detect_country(cells):
    for cell in cells:
        value = cell.strip()
        if not value:
            continue
        if valid_address(value):
            continue
        if re.match(r"^[0-9]{1,5}$", value):
            continue
        if re.match(r"^[A-Z]{2}$", value):
            return value
        if value.lower() in ("http", "https", "socks4", "socks5", "socks"):
            continue
        if re.search(r"\b(elite|anonymous|transparent|high|medium|low)\b", value.lower()):
            continue
        if re.search(r"[a-zA-Z]", value) and len(value) <= 60:
            return value
    return "Unknown"


def parse_html_records(html, default_protocol=None):
    parser = TableParser()
    try:
        parser.feed(html or "")
    except Exception:
        pass

    records = []
    for cells in parser.rows:
        address = None
        for cell in cells:
            address = valid_address(cell)
            if address:
                break
        if not address:
            # Some tables use separate IP and Port columns.
            for index in range(len(cells) - 1):
                ip = cells[index].strip()
                port = cells[index + 1].strip()
                if re.match(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$", ip) and re.match(r"^[0-9]{1,5}$", port):
                    address = valid_address(ip + ":" + port)
                    if address:
                        break
        if address:
            records.append({
                "address": address,
                "protocol": detect_protocol(cells, default_protocol),
                "country": detect_country(cells),
            })

    # Fallback for plain-text-like HTML where the proxy table is not represented
    # as ordinary tr/td nodes.
    if not records:
        for match in IP_PORT_RE.finditer(html or ""):
            address = valid_address(match.group(0))
            if address:
                records.append({"address": address, "protocol": default_protocol, "country": "Unknown"})
    return records


def parse_text_records(text, protocol=None):
    records = []
    for line in (text or "").splitlines():
        address = valid_address(line)
        if not address:
            continue
        line_protocol = protocol
        scheme_match = re.match(r"^\s*(http|https|socks4|socks5|socks)://", line, re.I)
        if scheme_match:
            line_protocol = scheme_match.group(1).lower()
        country = "Unknown"
        # SPYS text feeds put a two-letter country code immediately after IP:PORT.
        match = re.search(r"\b([A-Z]{2})-[A-Z!]+", line)
        if match:
            country = match.group(1)
        records.append({"address": address, "protocol": line_protocol, "country": country})
    return records


def parse_json_records(payload):
    if isinstance(payload, dict):
        items = None
        for key in ("proxies", "data", "results", "items"):
            value = payload.get(key)
            if isinstance(value, list):
                items = value
                break
        if items is None:
            return []
    elif isinstance(payload, list):
        items = payload
    else:
        return []

    records = []
    for item in items:
        if isinstance(item, str):
            address_text = item.strip()
            protocol = None
            if "://" in address_text:
                protocol = address_text.split("://", 1)[0].lower()
            address = valid_address(address_text)
            if address:
                records.append({"address": address, "protocol": protocol, "country": "Unknown"})
            continue
        if not isinstance(item, dict):
            continue

        address_text = (
            item.get("proxy") or item.get("address") or item.get("addr") or
            item.get("url") or ""
        )
        protocol = (item.get("protocol") or item.get("type") or item.get("scheme") or "")
        protocol = str(protocol).lower().strip()
        if "://" in str(address_text):
            detected = str(address_text).split("://", 1)[0].lower()
            if detected in VALID_SCHEMES:
                protocol = detected
        if not address_text and item.get("ip") and item.get("port"):
            address_text = "{0}:{1}".format(item.get("ip"), item.get("port"))
        address = valid_address(str(address_text))
        if not address:
            continue
        if protocol not in VALID_SCHEMES:
            protocol = None
        country = (
            item.get("countryName") or item.get("country_name") or
            item.get("country") or item.get("countryCode") or "Unknown"
        )
        records.append({"address": address, "protocol": protocol, "country": str(country)})
    return records


def get_response_text(session, url, timeout):
    response = session.get(url, timeout=timeout)
    response.raise_for_status()
    return response.text or ""


def collect_source(requests, session, source, timeout):
    name = source["name"]
    url = source["url"]
    kind = source["kind"]
    default_protocol = source.get("protocol")
    print("\n[{0}] {1}".format(name, url))
    try:
        if kind == "json":
            response = session.get(url, timeout=timeout)
            response.raise_for_status()
            records = parse_json_records(response.json())
        else:
            body = get_response_text(session, url, timeout)
            if kind == "html":
                records = parse_html_records(body, default_protocol)
            else:
                records = parse_text_records(body, default_protocol)
        print("  Найдено записей: {0}".format(len(records)))
        return records
    except Exception as error:
        print("  Источник пропущен: {0}".format(error))
        return []


def normalize_protocol(protocol):
    if not protocol:
        return None
    value = str(protocol).lower().strip()
    return value if value in VALID_SCHEMES else None


def merge_records(records):
    entries = set()
    metadata = {}
    for record in records:
        address = record.get("address")
        if not address:
            continue
        protocol = normalize_protocol(record.get("protocol"))
        key = "{0}://{1}".format(protocol, address) if protocol else address
        entries.add(key)
        country = (record.get("country") or "Unknown").strip()
        if country and country.lower() != "unknown":
            previous = metadata.get(key, {}).get("country")
            if not previous or previous.lower() == "unknown":
                metadata[key] = {"country": country}
    return entries, metadata


def read_existing(path):
    if not os.path.isfile(path):
        return set()
    with open(path, "r", encoding="utf-8", errors="ignore") as handle:
        return set(line.strip() for line in handle if line.strip() and not line.lstrip().startswith("#"))


def read_metadata(path):
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        if isinstance(payload, dict):
            value = payload.get("proxies", payload)
            return value if isinstance(value, dict) else {}
    except Exception:
        pass
    return {}


def write_outputs(output_path, metadata_path, entries, metadata, append=False):
    if append:
        entries.update(read_existing(output_path))
        old_metadata = read_metadata(metadata_path)
        for key, value in old_metadata.items():
            if key not in metadata:
                metadata[key] = value

    output_dir = os.path.dirname(output_path)
    if output_dir and not os.path.isdir(output_dir):
        os.makedirs(output_dir)
    temp_path = output_path + ".tmp"
    with open(temp_path, "w", encoding="utf-8", newline="\n") as handle:
        for value in sorted(entries):
            handle.write(value + "\n")
    os.replace(temp_path, output_path)

    metadata_payload = {
        "updated_at": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "proxies": metadata,
    }
    temp_meta = metadata_path + ".tmp"
    with open(temp_meta, "w", encoding="utf-8") as handle:
        json.dump(metadata_payload, handle, ensure_ascii=False, indent=2, sort_keys=True)
    os.replace(temp_meta, metadata_path)


def build_argument_parser():
    parser = argparse.ArgumentParser(description="Сбор публичных IPv4-прокси из актуальных TXT/JSON/HTML-источников")
    parser.add_argument("--timeout", type=float, default=18.0, help="тайм-аут запроса в секундах (по умолчанию: 18)")
    parser.add_argument("--output", default="proxy_scraped.txt", help="выходной TXT-файл")
    parser.add_argument("--append", action="store_true", help="добавлять к старому списку, а не заменять его")
    parser.add_argument("--no-pause", action="store_true", help="не ждать Enter перед закрытием окна")
    return parser


def pause_if_needed(no_pause):
    if not no_pause and os.name == "nt" and getattr(sys.stdin, "isatty", lambda: False)():
        try:
            input("\nНажми Enter, чтобы закрыть окно...")
        except (EOFError, KeyboardInterrupt):
            pass


def main():
    parser = build_argument_parser()
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout должен быть больше нуля")

    try:
        requests = load_requests()
    except Exception as error:
        print("Не удалось подготовить зависимости: {0}".format(error))
        return 1

    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})

    sources = [
        {"name": "Proxmint maintained JSON", "url": "https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/all.json", "kind": "json"},
        {"name": "Dahono maintained JSON", "url": "https://raw.githubusercontent.com/Dahono-com/free-proxy-list/main/proxies/proxies.json", "kind": "json"},
        {"name": "Free Proxy List (HTML)", "url": "https://free-proxy-list.net/", "kind": "html"},
        {"name": "SSL Proxy List (HTML)", "url": "https://free-proxy-list.net/ssl-proxy.html", "kind": "html", "protocol": "https"},
        {"name": "SPYS HTTP/S text feed", "url": "https://spys.me/proxy.txt", "kind": "text", "protocol": "http"},
        {"name": "SPYS SOCKS text feed", "url": "https://spys.me/socks.txt", "kind": "text", "protocol": "socks"},
    ]

    all_records = []
    try:
        for source in sources:
            records = collect_source(requests, session, source, args.timeout)
            all_records.extend(records)
            # Dahono's JSON is a convenience feed; if its schema changes, use the
            # four documented raw files rather than dropping the whole source.
            if source["name"] == "Proxmint maintained JSON" and not records:
                fallback_url = "https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/all.txt"
                all_records.extend(collect_source(requests, session, {
                    "name": "Proxmint TXT fallback", "url": fallback_url,
                    "kind": "text",
                }, args.timeout))
            if source["name"] == "Dahono maintained JSON" and not records:
                fallbacks = (
                    ("http", "http.txt"), ("https", "https.txt"),
                    ("socks4", "socks4.txt"), ("socks5", "socks5.txt"),
                )
                for proto, filename in fallbacks:
                    fallback_url = "https://raw.githubusercontent.com/Dahono-com/free-proxy-list/main/proxies/{0}".format(filename)
                    fallback = collect_source(requests, session, {
                        "name": "Dahono {0} fallback".format(proto),
                        "url": fallback_url, "kind": "text", "protocol": proto,
                    }, args.timeout)
                    all_records.extend(fallback)
    finally:
        session.close()

    entries, metadata = merge_records(all_records)
    output_path = args.output if os.path.isabs(args.output) else os.path.join(BASE_DIR, args.output)
    metadata_path = os.path.join(BASE_DIR, "proxy_metadata.json")
    try:
        write_outputs(output_path, metadata_path, entries, metadata, args.append)
    except OSError as error:
        print("Ошибка сохранения файлов: {0}".format(error))
        return 1

    print("\nСбор завершён.")
    print("Уникальных записей: {0}".format(len(entries)))
    print("  Список: {0}".format(output_path))
    print("  Метаданные стран: {0}".format(metadata_path))
    print("\nИсточники, которые не ответили или изменили формат, были пропущены.")
    return 0


if __name__ == "__main__":
    try:
        exit_code = main()
    except KeyboardInterrupt:
        print("\nСбор прерван пользователем.")
        exit_code = 130
    except Exception as error:
        print("Непредвиденная ошибка: {0}".format(error))
        exit_code = 1
    pause_if_needed("--no-pause" in sys.argv)
    sys.exit(exit_code)
