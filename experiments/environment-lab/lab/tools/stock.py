"""Plain stdlib file server used as an independent existing service in acceptance tests."""

from http.server import HTTPServer, SimpleHTTPRequestHandler

if __name__ == "__main__":
    server = HTTPServer(("127.0.0.1", 0), SimpleHTTPRequestHandler)
    print(server.server_port, flush=True)
    server.serve_forever()
