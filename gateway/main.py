"""Process entrypoint. Refuses to start when configuration is unsafe."""

from __future__ import annotations

import logging

from gateway.api import create_app
from gateway.config import load_settings
from gateway.runtime import build_runtime


def main() -> None:
    settings = load_settings()
    runtime = build_runtime(settings)
    app = create_app(runtime.settings, runtime.service, runtime.verifier)
    logging.getLogger("arsenal").info(
        "starting environment=%s hardened=%s",
        settings.arsenal_env,
        settings.hardened,
    )
    _serve(app, settings.bind_host, settings.bind_port)


def _serve(app: object, host: str, port: int) -> None:
    import uvicorn

    uvicorn.run(app, host=host, port=port, access_log=False)


if __name__ == "__main__":
    main()
