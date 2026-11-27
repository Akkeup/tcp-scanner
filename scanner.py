"""Bounded asynchronous TCP connect scanner (Python 3.9+)."""

import argparse
import asyncio
from collections import Counter
from dataclasses import dataclass
import errno
import ipaddress
import math
import socket
import sys
import time


@dataclass(frozen=True)
class Result:
    port: int
    state: str
    detail: str = ""


def parse_ports(value: str) -> list[int]:
    ports: set[int] = set()
    try:
        for part in value.split(","):
            bounds = part.strip().split("-")
            if len(bounds) == 1:
                start = end = int(bounds[0])
            elif len(bounds) == 2:
                start, end = map(int, bounds)
            else:
                raise ValueError
            if not 1 <= start <= end <= 65535:
                raise ValueError
            ports.update(range(start, end + 1))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "порты: 22,80,443 или 1-1024; допустимый диапазон 1–65535"
        ) from exc
    return sorted(ports)


def positive_timeout(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("таймаут должен быть конечным числом > 0")
    return number


def concurrency_value(value: str) -> int:
    number = int(value)
    if not 1 <= number <= 1024:
        raise argparse.ArgumentTypeError("параллелизм должен быть в диапазоне 1–1024")
    return number


async def resolve_target(host: str, family: int, timeout: float) -> tuple[int, tuple]:
    # Numeric addresses bypass the platform DNS resolver entirely.
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        actual_family = socket.AF_INET if address.version == 4 else socket.AF_INET6
        if family not in (socket.AF_UNSPEC, actual_family):
            raise ValueError("IP-адрес не соответствует выбранному семейству")
        if actual_family == socket.AF_INET6:
            # getaddrinfo also translates IPv6 interface scope names to indices.
            info = socket.getaddrinfo(host, 0, actual_family, socket.SOCK_STREAM,
                                      socket.IPPROTO_TCP, socket.AI_NUMERICHOST)
            return actual_family, info[0][4]
        return actual_family, (str(address), 0)
    info = await asyncio.wait_for(
        asyncio.get_running_loop().getaddrinfo(
            host, 0, family=family, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
        ), timeout,
    )
    return info[0][0], info[0][4]


async def probe(family: int, address: tuple, port: int, timeout: float) -> Result:
    target = (address[0], port, *address[2:])
    try:
        # Closing the raw socket is immediate, including on timeout/cancellation.
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.setblocking(False)
            await asyncio.wait_for(
                asyncio.get_running_loop().sock_connect(sock, target), timeout
            )
        return Result(port, "open")
    except asyncio.TimeoutError:
        return Result(port, "timeout", "нет ответа за отведённое время")
    except OSError as exc:
        if exc.errno == errno.ECONNREFUSED:
            return Result(port, "closed", "соединение отклонено")
        if exc.errno == errno.ETIMEDOUT:
            return Result(port, "timeout", "таймаут ОС")
        return Result(port, "error", str(exc))


async def scan(family: int, address: tuple, ports: list[int], timeout: float,
               concurrency: int) -> list[Result]:
    if concurrency < 1:
        raise ValueError("concurrency must be positive")
    pending = iter(ports)
    results: list[Result] = []

    async def worker() -> None:
        # No await between fetching ports: workers share this iterator safely
        # within one event loop. There is no task allocated per port.
        for port in pending:
            results.append(await probe(family, address, port, timeout))

    workers = [asyncio.create_task(worker()) for _ in range(min(concurrency, len(ports)))]
    try:
        await asyncio.gather(*workers)
    finally:
        for worker_task in workers:
            worker_task.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
    return sorted(results, key=lambda result: result.port)


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Асинхронный TCP connect-сканер")
    parser.add_argument("host", help="один IP-адрес или имя хоста")
    parser.add_argument("-p", "--ports", type=parse_ports, default=parse_ports("1-1024"))
    parser.add_argument("-t", "--timeout", type=positive_timeout, default=1.0,
                        help="таймаут подключения в секундах (по умолчанию 1)")
    parser.add_argument("-c", "--concurrency", type=concurrency_value, default=100,
                        help="число одновременных подключений, 1–1024 (по умолчанию 100)")
    parser.add_argument("--dns-timeout", type=positive_timeout, default=3.0,
                        help="таймаут ожидания DNS в секундах (по умолчанию 3)")
    family = parser.add_mutually_exclusive_group()
    family.add_argument("-4", dest="family", action="store_const", const=socket.AF_INET)
    family.add_argument("-6", dest="family", action="store_const", const=socket.AF_INET6)
    parser.set_defaults(family=socket.AF_UNSPEC)
    parser.add_argument("--open-only", action="store_true", help="показывать только открытые порты")
    return parser


async def run(args: argparse.Namespace) -> int:
    family, address = await resolve_target(args.host, args.family, args.dns_timeout)
    print(f"Цель: {args.host} → {address[0]} | портов: {len(args.ports)}", flush=True)
    started = time.monotonic()
    results = await scan(family, address, args.ports, args.timeout, args.concurrency)
    print("PORT/TCP  STATE    DETAIL")
    for result in results:
        if not args.open_only or result.state == "open":
            print(f"{result.port:<9} {result.state:<8} {result.detail}")
    counts = Counter(result.state for result in results)
    summary = ", ".join(f"{state}={counts[state]}" for state in ("open", "closed", "timeout", "error"))
    print(f"Итого: {summary}; {time.monotonic() - started:.2f} с")
    return 1 if counts["error"] else 0


def main() -> int:
    args = make_parser().parse_args()
    try:
        return asyncio.run(run(args))
    except asyncio.TimeoutError:
        print("Ошибка: истёк таймаут ожидания DNS", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nСканирование прервано", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
