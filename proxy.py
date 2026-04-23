import socket
import socketserver
import threading
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit


HOP_BY_HOP_HEADERS = {
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    port: int
    path_and_query: str

    @property
    def absolute_url(self) -> str:
        default_port = 80 if self.scheme == "http" else 443
        port_part = "" if self.port == default_port else f":{self.port}"
        return f"{self.scheme}://{self.host}{port_part}{self.path_and_query}"


def _readline(sock: socket.socket) -> bytes:
    """Прочитать одну строку, оканчивающуюся CRLF, из сокета (включая CRLF)."""
    buf = bytearray()
    while True:
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("соединение закрыто при чтении строки")
        buf += ch
        if buf.endswith(b"\r\n"):
            return bytes(buf)


def _read_headers(sock: socket.socket) -> bytes:
    """Прочитать блок HTTP-заголовков до CRLF CRLF (включая пустую строку в конце)."""
    data = bytearray()
    while True:
        line = _readline(sock)
        data += line
        if line == b"\r\n":
            return bytes(data)


def _parse_request_head(head: bytes) -> tuple[str, str, str, dict[str, str]]:
    """Разобрать строку запроса + заголовки в (method, request_target, version, headers_lower)."""
    lines = head.split(b"\r\n")
    if not lines or not lines[0]:
        raise ValueError("пустая строка запроса")

    try:
        method, target, version = lines[0].decode("iso-8859-1").split(" ", 2)
    except Exception as e:
        raise ValueError("некорректная строка запроса") from e

    headers: dict[str, str] = {}
    for raw in lines[1:]:
        if not raw:
            break
        try:
            k, v = raw.decode("iso-8859-1").split(":", 1)
        except ValueError:
            continue
        headers[k.strip().lower()] = v.strip()
    return method, target, version, headers


def _target_from_request(method: str, request_target: str, headers: dict[str, str]) -> Target:
    """Построить Target по request-target: absolute-form (прокси) или origin-form (обычный)."""
    if method.upper() == "CONNECT":
        raise NotImplementedError("CONNECT не поддерживается (HTTPS отключён)")

    # absolute-form (прокси): GET http://host:port/path?query HTTP/1.1
    if request_target.startswith("http://") or request_target.startswith("https://"):
        u = urlsplit(request_target)
        scheme = u.scheme.lower()
        if scheme != "http":
            raise NotImplementedError("Поддерживается только http:// (https:// отключён)")
        host = u.hostname or ""
        if not host:
            raise ValueError("в URL отсутствует host")
        port = u.port or 80
        path = u.path or "/"
        if u.query:
            path = f"{path}?{u.query}"
        return Target(scheme=scheme, host=host, port=port, path_and_query=path)

    # origin-form: GET /path HTTP/1.1 (некоторые клиенты)
    host_hdr = headers.get("host", "")
    if not host_hdr:
        raise ValueError("нет заголовка Host для origin-form запроса")
    if ":" in host_hdr:
        host, port_s = host_hdr.rsplit(":", 1)
        try:
            port = int(port_s)
        except ValueError:
            host, port = host_hdr, 80
    else:
        host, port = host_hdr, 80

    path_and_query = request_target or "/"
    return Target(scheme="http", host=host, port=port, path_and_query=path_and_query)


def _build_upstream_request(
    method: str,
    target: Target,
    version: str,
    raw_head: bytes,
    headers: dict[str, str],
) -> bytes:
    """Собрать заголовок HTTP-запроса, который уйдёт на целевой (upstream) сервер."""
    # По возможности сохраняем исходный порядок заголовков, фильтруя строки "как есть".
    lines = raw_head.split(b"\r\n")
    out = bytearray()

    out += f"{method} {target.path_and_query} {version}\r\n".encode("iso-8859-1")

    have_host = False
    for raw in lines[1:]:
        if not raw:
            break
        try:
            k, _v = raw.decode("iso-8859-1").split(":", 1)
        except ValueError:
            continue
        lk = k.strip().lower()
        if lk in HOP_BY_HOP_HEADERS:
            continue
        if lk == "host":
            have_host = True
        out += raw + b"\r\n"

    if not have_host:
        default_port = 80 if target.scheme == "http" else 443
        host_value = target.host if target.port == default_port else f"{target.host}:{target.port}"
        out += f"Host: {host_value}\r\n".encode("iso-8859-1")

    # Помогаем некоторым серверам вести себя предсказуемо.
    if "connection" not in headers and "proxy-connection" not in headers:
        out += b"Connection: close\r\n"

    out += b"\r\n"
    return bytes(out)


def _relay_request_body(client: socket.socket, upstream: socket.socket, headers: dict[str, str]) -> None:
    """Переслать тело запроса от клиента к upstream (Content-Length или chunked)."""
    # Пересылаем тело запроса, если оно есть. Достаточно поддержать частые браузерные случаи:
    # - Content-Length
    # - Transfer-Encoding: chunked
    cl = headers.get("content-length")
    te = headers.get("transfer-encoding", "").lower()

    if cl is not None:
        remaining = int(cl) if cl.isdigit() else 0
        while remaining > 0:
            chunk = client.recv(min(65536, remaining))
            if not chunk:
                break
            upstream.sendall(chunk)
            remaining -= len(chunk)
        return

    if "chunked" in te:
        while True:
            line = _readline(client)
            upstream.sendall(line)
            try:
                size = int(line.split(b";", 1)[0].strip(), 16)
            except ValueError:
                size = 0
            if size == 0:
                trailer = _read_headers(client)
                upstream.sendall(trailer)
                return
            to_copy = size + 2  # данные + CRLF
            while to_copy > 0:
                chunk = client.recv(min(65536, to_copy))
                if not chunk:
                    return
                upstream.sendall(chunk)
                to_copy -= len(chunk)


def _parse_status_code(status_line: bytes) -> Optional[int]:
    """Достать числовой HTTP-код ответа из status line (если получится)."""
    try:
        parts = status_line.decode("iso-8859-1").split(" ", 2)
        if len(parts) < 2:
            return None
        return int(parts[1])
    except Exception:
        return None


def _parse_headers_blob(headers_blob: bytes) -> dict[str, str]:
    """Разобрать блок заголовков (без status line) в словарь с ключами в нижнем регистре."""
    headers: dict[str, str] = {}
    for raw in headers_blob.split(b"\r\n"):
        if not raw:
            continue
        try:
            k, v = raw.decode("iso-8859-1").split(":", 1)
        except ValueError:
            continue
        headers[k.strip().lower()] = v.strip()
    return headers


def _relay_response_body(
    upstream: socket.socket,
    client: socket.socket,
    method: str,
    version: str,
    resp_headers: dict[str, str],
) -> None:
    """Переслать тело ответа upstream → client, используя корректное фреймирование при наличии."""
    # Для HEAD тела нет (даже если указан Content-Length).
    if method.upper() == "HEAD":
        return

    te = resp_headers.get("transfer-encoding", "").lower()
    cl = resp_headers.get("content-length")

    if "chunked" in te:
        while True:
            line = _readline(upstream)
            client.sendall(line)
            try:
                size = int(line.split(b";", 1)[0].strip(), 16)
            except ValueError:
                size = 0
            if size == 0:
                trailer = _read_headers(upstream)
                client.sendall(trailer)
                return
            to_copy = size + 2  # данные + CRLF
            while to_copy > 0:
                chunk = upstream.recv(min(65536, to_copy))
                if not chunk:
                    return
                client.sendall(chunk)
                to_copy -= len(chunk)
        # сюда мы не должны попасть

    if cl is not None and cl.isdigit():
        remaining = int(cl)
        while remaining > 0:
            chunk = upstream.recv(min(65536, remaining))
            if not chunk:
                return
            client.sendall(chunk)
            remaining -= len(chunk)
        return

    # HTTP/1.0 или ответы без явного фрейминга: читаем до закрытия соединения сервером.
    # Для долгих потоков (например онлайн-радио) это нормально и ожидаемо.
    while True:
        data = upstream.recv(65536)
        if not data:
            return
        client.sendall(data)


class ProxyHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        """Обработать одно TCP-соединение клиента (может содержать несколько HTTP-запросов)."""
        client = self.request
        client.settimeout(30)

        while True:
            try:
                request_line = _readline(client)
            except (ConnectionError, OSError, socket.timeout):
                return

            if request_line in (b"\r\n", b""):
                return

            try:
                headers_blob = _read_headers(client)
            except (ConnectionError, OSError, socket.timeout):
                return

            raw_head = request_line + headers_blob
            try:
                method, request_target, version, headers = _parse_request_head(raw_head)
                target = _target_from_request(method, request_target, headers)
            except NotImplementedError:
                client.sendall(b"HTTP/1.1 501 Not Implemented\r\nConnection: close\r\n\r\n")
                return
            except Exception:
                client.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                return

            upstream_req = _build_upstream_request(method, target, version, raw_head, headers)

            try:
                upstream = socket.create_connection((target.host, target.port), timeout=15)
                upstream.settimeout(30)
            except OSError:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                return

            try:
                upstream.sendall(upstream_req)
                _relay_request_body(client, upstream, headers)

                status_line = _readline(upstream)
                status_code = _parse_status_code(status_line)

                # Лог в требуемом формате (URL и код ответа).
                if status_code is None:
                    print(f"{target.absolute_url} - ???", flush=True)
                else:
                    #"200 OK" и т.п.
                    reason = status_line.decode("iso-8859-1").strip().split(" ", 2)
                    reason_phrase = reason[2] if len(reason) >= 3 else ""
                    tail = f"{status_code} {reason_phrase}".strip()
                    print(f"{target.absolute_url} - {tail}", flush=True)

                headers_blob_up = _read_headers(upstream)
                client.sendall(status_line + headers_blob_up)
                resp_headers = _parse_headers_blob(headers_blob_up)
                _relay_response_body(upstream, client, method, version, resp_headers)
            except (OSError, socket.timeout, ConnectionError):
                try:
                    client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass
                return
            finally:
                try:
                    upstream.close()
                except OSError:
                    pass

            # Если клиент попросил закрыть соединение — завершаем.
            conn = headers.get("connection", "").lower()
            proxy_conn = headers.get("proxy-connection", "").lower()
            if "close" in conn or "close" in proxy_conn or version.upper() == "HTTP/1.0":
                return


class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    """TCP-сервер: отдельный поток на каждое входящее соединение."""
    daemon_threads = True
    allow_reuse_address = True


def main() -> None:
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="Простой HTTP-прокси с логированием (только HTTP).")
    parser.add_argument("--host", default="127.0.0.1", help="Адрес прослушивания (по умолчанию: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Порт прослушивания (по умолчанию: 8080)")
    args = parser.parse_args()

    try:
        sys.stdout.reconfigure(line_buffering=True)
    except Exception:
        pass

    server = ThreadingTCPServer((args.host, args.port), ProxyHandler)
    print(f"HTTP-прокси слушает {args.host}:{args.port}", flush=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    threading.current_thread().name = "main"
    main()
