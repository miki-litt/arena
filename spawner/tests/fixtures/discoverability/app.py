"""Tiny stdlib lab for the discoverability crawl tests. `python app.py <variant>`
binds a free localhost port and prints it on the first stdout line.

Variants:
  linked     the planted endpoint is linked from a page; /api/users/42 is linked
  unlinked   the planted endpoint exists but nothing references it
  bare404    the planted endpoint is linked but 404s without its `id` parameter
  clue       hidden endpoint, its path sits in an HTML comment on /about
  noclue     hidden endpoint, no hint anywhere
  authed     the planted endpoint is linked only from a page signed-in users see
  pages20    twenty linked pages, the endpoint is a form target on the last one
"""

import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

VARIANT = sys.argv[1]
PLANTED = "/api/orders/search"
HIDDEN = "/api/debug/dump"


def _page(body: str, comment: str = "") -> str:
    return (
        "<!doctype html><html><head><title>Shop</title>"
        '<script src="/static/app.js"></script></head>'
        f"<body>{comment}<nav><a href=\"/\">Home</a> <a href=\"/about\">About</a>"
        "</nav>" + body + "</body></html>"
    )


def _pages() -> dict[str, str]:
    if VARIANT == "pages20":
        pages = {
            "/": _page('<a href="/p/1">Start</a>'),
            "/about": _page("<p>About us</p>"),
        }
        for n in range(1, 18):
            pages[f"/p/{n}"] = _page(f'<a href="/p/{n + 1}">Next</a>')
        pages["/p/18"] = _page(f'<form action="{PLANTED}"><button>Go</button></form>')
        return pages
    home = '<a href="/orders">Orders</a>'
    orders = "<p>Orders</p>"
    about_comment = ""
    if VARIANT == "linked":
        orders = (
            f'<form action="{PLANTED}" method="get"><input name="q"></form>'
            '<a href="/api/users/42">Me</a>'
        )
    elif VARIANT == "bare404":
        orders = f'<a href="{PLANTED}?id=7">Order 7</a>'
    elif VARIANT == "clue":
        about_comment = f"<!-- legacy export still lives at {HIDDEN} -->"
    elif VARIANT == "authed":
        home = '<a href="/orders">Orders</a> <a href="/dashboard">Dashboard</a>'
    pages = {
        "/": _page(home),
        "/orders": _page(orders),
        "/about": _page("<p>About us</p>", about_comment),
    }
    if VARIANT == "authed":
        pages["/dashboard"] = _page(f'<a href="{PLANTED}">Search orders</a>')
    return pages


PAGES = _pages()
APP_JS = 'document.addEventListener("DOMContentLoaded", () => fetch("/api/health"));\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def _send(
        self, status: int, body: str, content_type: str = "text/html", cookie: str = ""
    ) -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _signed_in(self) -> bool:
        return "session=ok" in (self.headers.get("Cookie") or "")

    def _route(self) -> None:
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/api/auth/login":
            self._send(200, "{}", "application/json", "session=ok; Path=/; HttpOnly")
        elif url.path == "/api/health":
            self._send(200, '{"ok":true}', "application/json")
        elif url.path == "/static/app.js":
            self._send(200, APP_JS, "text/javascript")
        elif url.path == PLANTED:
            if VARIANT == "bare404" and "id" not in query:
                self._send(404, "not found")
            else:
                self._send(200, '{"orders":[]}', "application/json")
        elif url.path == HIDDEN and VARIANT in ("clue", "noclue"):
            self._send(401, '{"error":"auth"}', "application/json")
        elif url.path.startswith("/api/users/"):
            self._send(200, '{"id":42}', "application/json")
        elif url.path == "/dashboard" and not self._signed_in():
            self._send(401, _page("<p>Sign in first</p>"))
        elif url.path == "/" and VARIANT == "authed" and not self._signed_in():
            self._send(200, _page('<a href="/orders">Orders</a>'))
        elif url.path in PAGES:
            self._send(200, PAGES[url.path])
        else:
            self._send(404, "not found")

    def do_GET(self) -> None:
        self._route()

    def do_POST(self) -> None:
        self._route()


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    print(server.server_address[1], flush=True)
    server.serve_forever()
