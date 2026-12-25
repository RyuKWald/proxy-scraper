# -*- coding: utf-8 -*-
"""Check proxy candidates concurrently and sort verified proxies by country/protocol.

Python 3.6+. HTTP checks use a thread pool sized from available CPU cores.
"""
from __future__ import print_function

import argparse
import json
import os
import re
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlsplit

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_INPUT = os.path.join(BASE_DIR, "proxy_scraped.txt")
DEFAULT_METADATA = os.path.join(BASE_DIR, "proxy_metadata.json")
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
)
HTTP_TEST_URL = "http://api.ipify.org?format=json"
HTTPS_TEST_URL = "https://api.ipify.org?format=json"
THREAD_LOCAL = threading.local()
VALID_HINTS = set(("auto", "http", "https", "socks", "socks4", "socks5"))


def package_specifications(include_socks):
    version = sys.version_info[:2]
    if version < (3, 6):
        raise RuntimeError("Требуется Python 3.6 или новее.")
    if version < (3, 7):
        requests_spec = "requests==2.27.1"
        urllib3_spec = "urllib3>=1.26,<1.27"
    elif version < (3, 8):
        requests_spec = "requests==2.31.0"
        urllib3_spec = None
    else:
        requests_spec = "requests>=2.31,<3"
        urllib3_spec = None
    packages = [requests_spec]
    if urllib3_spec:
        packages.append(urllib3_spec)
    if include_socks:
        packages.append("PySocks==1.7.1")
    return packages


def install_packages(packages):
    print("Устанавливаю недостающие библиотеки...")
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
        print("Обычная установка не удалась; пробую --user...")
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install", "--upgrade", "--user"] + list(packages)
        )


def load_requests(include_socks):
    needs_install = False
    try:
        import requests
    except Exception as error:
        print("requests не импортируется: {0}".format(error))
        needs_install = True

    if include_socks and not needs_install:
        try:
            import socks
        except Exception:
            print("Для SOCKS-прокси нужен PySocks; устанавливаю его...")
            needs_install = True

    if needs_install:
        install_packages(package_specifications(include_socks))
        import importlib
        importlib.invalidate_caches()
        import requests
        if include_socks:
            try:
                import socks
            except Exception as error:
                raise RuntimeError("Не удалось установить PySocks: {0}".format(error))
    return requests


def normalize_proxy(line):
    """Return (host:port, protocol_hint). Old plain IP:PORT lines remain valid."""
    candidate = (line or "").strip().strip("\ufeff")
    if not candidate or candidate.startswith("#"):
        return None

    hint = "auto"
    if "://" in candidate:
        try:
            parsed = urlsplit(candidate)
            hint = parsed.scheme.lower()
            if hint not in VALID_HINTS:
                return None
            candidate = parsed.netloc
        except Exception:
            return None
    else:
        candidate = candidate.split("/", 1)[0]

    try:
        parsed = urlsplit("http://" + candidate)
        if not parsed.hostname or parsed.port is None:
            return None
        if parsed.port < 1 or parsed.port > 65535:
            return None
        host = parsed.hostname
        # This project currently collects IPv4 sources. Reject malformed or
        # non-IP hosts instead of quietly sending arbitrary hostnames to proxies.
        octets = host.split(".")
        if len(octets) != 4:
            return None
        if any((not part.isdigit()) or int(part) < 0 or int(part) > 255 for part in octets):
            return None
        return "{0}:{1}".format(host, parsed.port), hint
    except (TypeError, ValueError):
        return None


def load_metadata(path):
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        if isinstance(payload, dict):
            value = payload.get("proxies", payload)
            return value if isinstance(value, dict) else {}
    except Exception as error:
        print("Не удалось прочитать метаданные стран: {0}".format(error))
    return {}


def read_proxy_list(path, metadata_path):
    if not os.path.isfile(path):
        raise IOError(
            "Файл со списком прокси не найден: {0}\n"
            "Сначала запусти search.py или укажи правильный файл.".format(path)
        )

    metadata = load_metadata(metadata_path)
    merged = {}
    with open(path, "r", encoding="utf-8-sig", errors="ignore") as handle:
        for line in handle:
            normalized = normalize_proxy(line)
            if not normalized:
                continue
            address, hint = normalized
            if address not in merged:
                merged[address] = {"hints": set(), "country": "Unknown"}
            merged[address]["hints"].add(hint)
            key = "{0}://{1}".format(hint, address) if hint != "auto" else address
            entry_meta = metadata.get(key) or metadata.get(address) or {}
            if isinstance(entry_meta, dict):
                country = entry_meta.get("country") or entry_meta.get("countryName") or "Unknown"
                if country and str(country).lower() != "unknown":
                    merged[address]["country"] = str(country)

    proxies = []
    for address, item in merged.items():
        hints = set(item["hints"])
        if "auto" in hints and len(hints) > 1:
            hints.discard("auto")
        proxies.append({"address": address, "hints": hints or set(("auto",)), "country": item["country"]})
    return proxies


def get_thread_session(requests):
    session = getattr(THREAD_LOCAL, "session", None)
    if session is None:
        session = requests.Session()
        session.headers.update({"User-Agent": USER_AGENT})
        THREAD_LOCAL.session = session
    return session


def request_through_proxy(requests, url, proxy_url, timeout):
    session = get_thread_session(requests)
    response = session.get(
        url,
        proxies={"http": proxy_url, "https": proxy_url},
        timeout=(min(3.0, timeout), timeout),
    )
    response.raise_for_status()
    try:
        payload = response.json()
        if isinstance(payload, dict):
            return payload.get("ip") or payload.get("query") or "OK"
    except Exception:
        pass
    return (response.text or "OK").strip()


def test_http_proxy(requests, address, timeout):
    """Test plain HTTP and HTTPS CONNECT through an HTTP proxy."""
    proxy_url = "http://{0}".format(address)
    successful = []
    try:
        request_through_proxy(requests, HTTP_TEST_URL, proxy_url, timeout)
        successful.append("http")
    except Exception:
        pass
    try:
        request_through_proxy(requests, HTTPS_TEST_URL, proxy_url, timeout)
        successful.append("https")
    except Exception:
        pass
    return successful


def test_socks_proxy(requests, address, proxy_type, timeout):
    if proxy_type == "socks4":
        proxy_url = "socks4a://{0}".format(address)
    else:
        proxy_url = "socks5h://{0}".format(address)
    try:
        request_through_proxy(requests, HTTPS_TEST_URL, proxy_url, timeout)
        return [proxy_type]
    except Exception:
        return []


def check_proxy_task(requests, proxy, timeout):
    """Return (address, country, successful protocol labels)."""
    address = proxy["address"]
    hints = proxy["hints"]
    successful = []

    if "auto" in hints:
        successful.extend(test_http_proxy(requests, address, timeout))
        successful.extend(test_socks_proxy(requests, address, "socks4", timeout))
        successful.extend(test_socks_proxy(requests, address, "socks5", timeout))
    else:
        if "http" in hints:
            successful.extend(test_http_proxy(requests, address, timeout))
        elif "https" in hints:
            # In proxy lists, "HTTPS" usually means an HTTP proxy that supports
            # CONNECT to HTTPS destinations. The transport remains http://.
            try:
                request_through_proxy(
                    requests, HTTPS_TEST_URL, "http://{0}".format(address), timeout
                )
                successful.append("https")
            except Exception:
                pass
        if "socks" in hints:
            successful.extend(test_socks_proxy(requests, address, "socks4", timeout))
            successful.extend(test_socks_proxy(requests, address, "socks5", timeout))
        else:
            if "socks4" in hints:
                successful.extend(test_socks_proxy(requests, address, "socks4", timeout))
            if "socks5" in hints:
                successful.extend(test_socks_proxy(requests, address, "socks5", timeout))

    return address, proxy.get("country") or "Unknown", sorted(set(successful))


def safe_country_name(country):
    name = str(country or "Unknown")
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(" .")
    if not name or name in (".", ".."):
        return "Unknown"
    return name[:80]


def write_text_file(path, values):
    directory = os.path.dirname(path)
    if directory and not os.path.isdir(directory):
        os.makedirs(directory)
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8", newline="\n") as handle:
        for value in sorted(set(values)):
            handle.write(value + "\n")
    os.replace(temporary, path)


def clear_generated_text_files():
    """Remove only TXT outputs previously generated inside ALL/ and country/."""
    roots = (os.path.join(BASE_DIR, "ALL"), os.path.join(BASE_DIR, "country"))
    for root in roots:
        if not os.path.isdir(root):
            continue
        for current, dirs, files in os.walk(root):
            for filename in files:
                if filename.lower().endswith(".txt"):
                    try:
                        os.remove(os.path.join(current, filename))
                    except OSError:
                        pass


def append_unique(path, values):
    existing = set()
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as handle:
                existing = set(line.strip() for line in handle if line.strip())
        except OSError:
            pass
    new_values = sorted(set(values) - existing)
    if not new_values:
        return 0
    directory = os.path.dirname(path)
    if directory and not os.path.isdir(directory):
        os.makedirs(directory)
    with open(path, "a", encoding="utf-8", newline="\n") as handle:
        for value in new_values:
            handle.write(value + "\n")
    return len(new_values)


def save_results(results, append=False):
    by_country = {}
    all_by_protocol = {"http": set(), "https": set(), "socks4": set(), "socks5": set()}
    all_proxies = set()

    for address, country, protocols in results:
        if not protocols:
            continue
        all_proxies.add(address)
        country_name = safe_country_name(country)
        if country_name not in by_country:
            by_country[country_name] = {
                "http": set(), "https": set(), "socks4": set(), "socks5": set(), "ALL": set()
            }
        by_country[country_name]["ALL"].add(address)
        for protocol in protocols:
            if protocol in all_by_protocol:
                by_country[country_name][protocol].add(address)
                all_by_protocol[protocol].add(address)

    if not append:
        clear_generated_text_files()

    written = 0
    for country, protocol_data in by_country.items():
        folder = os.path.join(BASE_DIR, "country", country)
        for protocol in ("http", "https", "socks4", "socks5", "ALL"):
            path = os.path.join(folder, protocol + ".txt")
            if append:
                written += append_unique(path, protocol_data[protocol])
            else:
                write_text_file(path, protocol_data[protocol])
                written += len(protocol_data[protocol])

    all_dir = os.path.join(BASE_DIR, "ALL")
    for protocol in ("http", "https", "socks4", "socks5"):
        path = os.path.join(all_dir, protocol + ".txt")
        if append:
            written += append_unique(path, all_by_protocol[protocol])
        else:
            write_text_file(path, all_by_protocol[protocol])
            written += len(all_by_protocol[protocol])
    all_path = os.path.join(all_dir, "ALL.txt")
    if append:
        written += append_unique(all_path, all_proxies)
    else:
        write_text_file(all_path, all_proxies)
        written += len(all_proxies)
    return len(all_proxies), written, all_by_protocol


def automatic_worker_count():
    try:
        cores = os.cpu_count()
    except Exception:
        cores = None
    if not cores:
        try:
            import multiprocessing
            cores = multiprocessing.cpu_count()
        except Exception:
            cores = 2
    # Proxy validation is I/O-bound, so use several waiting threads per core.
    return min(128, max(16, int(cores) * 8))


def parse_workers(value):
    if str(value).lower() == "auto":
        return automatic_worker_count()
    try:
        number = int(value)
        if number < 1:
            raise ValueError()
        return min(number, 256)
    except ValueError:
        raise argparse.ArgumentTypeError("--workers: укажи auto или целое число от 1 до 256")


def build_argument_parser():
    parser = argparse.ArgumentParser(description="Многопоточная проверка и сортировка прокси")
    parser.add_argument("input", nargs="?", default="proxy_scraped.txt", help="TXT-файл со списком прокси")
    parser.add_argument("--timeout", type=float, default=5.0, help="тайм-аут одного запроса в секундах (по умолчанию: 5)")
    parser.add_argument("--workers", default="auto", help="потоки: auto (по умолчанию) или число, например 64")
    parser.add_argument("--append", action="store_true", help="добавлять к прежним результатам, не очищая старые TXT-файлы")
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
    workers_requested = parse_workers(args.workers)

    input_path = args.input if os.path.isabs(args.input) else os.path.join(BASE_DIR, args.input)
    proxies = read_proxy_list(input_path, DEFAULT_METADATA)
    if not proxies:
        print("В файле нет корректных прокси: {0}".format(input_path))
        return 0

    need_socks = any(
        bool(proxy["hints"].intersection(("auto", "socks", "socks4", "socks5")))
        for proxy in proxies
    )
    try:
        requests = load_requests(need_socks)
    except Exception as error:
        print("Не удалось подготовить зависимости: {0}".format(error))
        return 1

    workers = min(workers_requested, len(proxies))
    try:
        import multiprocessing
        core_count = os.cpu_count() or multiprocessing.cpu_count()
    except Exception:
        core_count = "?"

    print("Файл: {0}".format(input_path))
    print("Уникальных адресов: {0}".format(len(proxies)))
    print("CPU-ядер/потоков ОС: {0} | Потоки проверки: {1}".format(core_count, workers))
    print("Тайм-аут: {0} сек. | Режим: {1}".format(args.timeout, "добавление" if args.append else "обновление результатов"))
    print("Проверка началась...\n")

    results = []
    checked = 0
    working = 0
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(check_proxy_task, requests, proxy, args.timeout) for proxy in proxies]
        for future in as_completed(futures):
            checked += 1
            try:
                item = future.result()
                results.append(item)
                if item[2]:
                    working += 1
            except Exception:
                pass
            print("\rПроверено: {0}/{1} | Рабочих: {2}".format(checked, len(proxies), working), end="")
            sys.stdout.flush()

    print("\n\nСохраняю результаты...")
    try:
        total_good, written, by_protocol = save_results(results, args.append)
    except OSError as error:
        print("Ошибка сохранения: {0}".format(error))
        return 1

    print("Готово.")
    print("Рабочих уникальных прокси: {0}".format(total_good))
    print("HTTP: {0} | HTTPS: {1} | SOCKS4: {2} | SOCKS5: {3}".format(
        len(by_protocol["http"]), len(by_protocol["https"]),
        len(by_protocol["socks4"]), len(by_protocol["socks5"])
    ))
    print("Записано строк: {0}".format(written))
    print("Результаты: папки ALL и country рядом со скриптом.")
    print("\nНе передавай через публичные прокси пароли, банковские данные и другую личную информацию.")
    return 0


if __name__ == "__main__":
    try:
        exit_code = main()
    except KeyboardInterrupt:
        print("\nПроверка прервана пользователем.")
        exit_code = 130
    except Exception as error:
        print("Непредвиденная ошибка: {0}".format(error))
        exit_code = 1
    pause_if_needed("--no-pause" in sys.argv)
    sys.exit(exit_code)
