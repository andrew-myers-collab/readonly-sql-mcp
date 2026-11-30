"""Start the server: python -m readonly_sql_mcp"""

import uvicorn  # pip install uvicorn (installed with mcp)

from .server import Settings, build_http_app


def main():
    settings = Settings.from_env()
    app = build_http_app(settings)
    auth = f"access file {settings.access_file}" if settings.access_file else "single token"
    print(f"readonly-sql-mcp on http://{settings.host}:{settings.port}/mcp  db={settings.db_url}  "
          f"auth={auth}")
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="warning")


if __name__ == "__main__":
    main()
