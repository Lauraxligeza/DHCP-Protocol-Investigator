import uvicorn

from python.diagnostics.service import require_unprivileged


def main():
    require_unprivileged()
    uvicorn.run("python.api.app:app", host="127.0.0.1", port=8765,
                proxy_headers=False, access_log=False, limit_concurrency=8,
                timeout_keep_alive=5)


if __name__ == "__main__":
    main()
