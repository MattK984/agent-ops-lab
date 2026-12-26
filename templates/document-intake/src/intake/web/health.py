"""For the health check of the container: does the page answer? Uses the one page without a session."""

from http.client import HTTPConnection

from intake.web.access import CODE_PATH

if __name__ == "__main__":
    # not urllib: it would use a proxy from the environment
    connection = HTTPConnection("127.0.0.1", 4030, timeout=3)
    connection.request("GET", CODE_PATH)
    raise SystemExit(0 if connection.getresponse().status == 200 else 1)
