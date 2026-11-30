import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel
from pymongo.errors import PyMongoError

from app.auth import require_login
from app.auth import router as auth_router
from app.containers import router as containers_router
from app.db import connect, ensure_indexes
from app.export import router as export_router
from app.findings import router as findings_router
from app.groups import router as groups_router
from app.notifications import router as notifications_router
from app.packages import router as packages_router
from app.schedule import router as schedule_router
from app.sources import router as sources_router
from app.ssh import ensure_key
from app.ssh import router as ssh_router
from app.targets import router as targets_router
from app.targets import scans_router
from app.trends import router as trends_router

log = logging.getLogger(__name__)
WEB_DIR = Path(os.getenv("WEB_DIR", Path(__file__).parents[2] / "web/dist/web/browser")).resolve()


async def create_indexes_unless_database_is_down(database) -> None:
    try:
        await ensure_indexes(database)
    except PyMongoError as error:
        log.warning("Indexes not created: %s", error)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    ensure_key()
    app.state.mongo = connect()
    await create_indexes_unless_database_is_down(app.state.mongo.get_default_database())
    yield
    await app.state.mongo.close()


app = FastAPI(
    title="Atalaya",
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url=None,
    swagger_ui_oauth2_redirect_url=None,
    openapi_url="/api/openapi.json",
)
app.middleware("http")(require_login)


@app.exception_handler(RequestValidationError)
async def describe_invalid_request_without_its_values(
    request: Request, error: RequestValidationError
) -> JSONResponse:
    detail = [
        {"type": issue["type"], "loc": issue["loc"], "msg": issue["msg"]}
        for issue in error.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": detail})


@app.exception_handler(PyMongoError)
async def report_database_error(request: Request, error: PyMongoError) -> JSONResponse:
    log.error("Database error: %s", error)
    return JSONResponse(status_code=503, content={"detail": "Database error"})


class Health(BaseModel):
    api: bool
    db: bool


@app.get("/api/health")
async def health(request: Request, response: Response) -> Health:
    try:
        await request.app.state.mongo.admin.command("ping")
    except PyMongoError:
        response.status_code = 503
        return Health(api=True, db=False)
    return Health(api=True, db=True)


app.include_router(auth_router)
app.include_router(sources_router)
app.include_router(ssh_router)
app.include_router(targets_router)
app.include_router(findings_router)
app.include_router(groups_router)
app.include_router(scans_router)
app.include_router(packages_router)
app.include_router(containers_router)
app.include_router(schedule_router)
app.include_router(export_router)
app.include_router(trends_router)
app.include_router(notifications_router)


@app.get("/api/{path:path}", include_in_schema=False)
async def api_not_found(path: str) -> None:
    raise HTTPException(status_code=404)


def serve_compiled_web_app(web_dir: Path) -> None:
    @app.get("/{path:path}", include_in_schema=False)
    async def web(path: str) -> FileResponse:
        file = (web_dir / path).resolve()
        if file.is_relative_to(web_dir) and file.is_file():
            return FileResponse(file)
        return FileResponse(web_dir / "index.html")


if WEB_DIR.is_dir():
    serve_compiled_web_app(WEB_DIR)
