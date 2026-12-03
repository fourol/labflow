"""
LabFlow — легкая, высокопроизводительная веб-платформа для выдачи заданий,
сбора отчетов и потоковой проверки работ в браузере.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
import time
import uuid
import zipfile
from collections import defaultdict
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import quote

from dotenv import load_dotenv
from fastapi import (
    BackgroundTasks,
    FastAPI,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    UploadFile,
)
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from database import BASE_DIR, db_session, init_db

load_dotenv(BASE_DIR / ".env")

TEACHER_PASSWORD = os.getenv("TEACHER_PASSWORD", "admin123")
SECRET_KEY = os.getenv("SECRET_KEY", "labflow-dev-secret-key-change-in-production")
MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "25"))
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024
COOKIE_NAME = "labflow_session"
SESSION_TTL_SECONDS = 60 * 60 * 24 * 14  # 14 дней

STORAGE_DIR = BASE_DIR / "storage"
ASSIGNMENTS_DIR = STORAGE_DIR / "assignments"
SUBMISSIONS_RAW_DIR = STORAGE_DIR / "submissions_raw"
SUBMISSIONS_PDF_DIR = STORAGE_DIR / "submissions_pdf"

ALLOWED_SUBMISSION_EXTS = {".pdf", ".docx", ".doc"}
ALLOWED_ASSIGNMENT_EXTS = {".pdf", ".docx", ".doc", ".zip", ".rar", ".7z", ".txt", ".pptx", ".xlsx"}
VALID_GRADES = {"5", "4", "3", "Зачет", ""}


def ensure_directories() -> None:
    for d in (
        STORAGE_DIR,
        ASSIGNMENTS_DIR,
        SUBMISSIONS_RAW_DIR,
        SUBMISSIONS_PDF_DIR,
        BASE_DIR / "static" / "css",
        BASE_DIR / "templates",
    ):
        d.mkdir(parents=True, exist_ok=True)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    ensure_directories()
    init_db()
    yield


app = FastAPI(title="LabFlow", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


# ---------------------------------------------------------------------------
# Безопасность, сессии и вспомогательные функции
# ---------------------------------------------------------------------------


def _sign_payload(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii")
    sig = hmac.new(SECRET_KEY.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def _verify_token(token: str | None) -> dict[str, Any] | None:
    if not token or "." not in token:
        return None
    b64, sig = token.rsplit(".", 1)
    expected = hmac.new(SECRET_KEY.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        data = json.loads(base64.urlsafe_b64decode(b64.encode("ascii")).decode("utf-8"))
        if int(data.get("exp", 0)) < int(time.time()):
            return None
        return data
    except Exception:
        return None


def set_session_cookie(response: Response, payload: dict[str, Any]) -> None:
    full_payload = {**payload, "exp": int(time.time()) + SESSION_TTL_SECONDS}
    response.set_cookie(
        key=COOKIE_NAME,
        value=_sign_payload(full_payload),
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
    )


def get_session_user(request: Request) -> dict[str, Any] | None:
    return _verify_token(request.cookies.get(COOKIE_NAME))


def get_teacher_or_none(request: Request) -> dict[str, Any] | None:
    user = get_session_user(request)
    if user and user.get("role") == "teacher":
        return user
    return None


def require_teacher_api(request: Request) -> dict[str, Any]:
    user = get_teacher_or_none(request)
    if not user:
        raise HTTPException(status_code=401, detail="Требуется авторизация преподавателя")
    return user


def get_student_or_none(request: Request) -> dict[str, Any] | None:
    user = get_session_user(request)
    if not user or user.get("role") != "student":
        return None
    student_id = user.get("student_id")
    if not student_id:
        return None
    with db_session() as conn:
        row = conn.execute(
            "SELECT id, group_name, full_name FROM students WHERE id = ?",
            (int(student_id),),
        ).fetchone()
        return dict(row) if row else None


def require_student_api(request: Request) -> dict[str, Any]:
    student = get_student_or_none(request)
    if not student:
        raise HTTPException(status_code=401, detail="Требуется авторизация студента")
    return student


def _safe_storage_path(path_str: str | None) -> Path | None:
    if not path_str:
        return None
    candidate = Path(path_str)
    if not candidate.is_absolute():
        candidate = BASE_DIR / candidate
    try:
        resolved = candidate.resolve()
        storage_resolved = STORAGE_DIR.resolve()
        if storage_resolved in resolved.parents or resolved == storage_resolved:
            return resolved
    except Exception:
        return None
    return None


def _remove_file_if_exists(path_str: str | None) -> None:
    safe_path = _safe_storage_path(path_str)
    if safe_path and safe_path.is_file():
        try:
            safe_path.unlink()
        except OSError:
            pass


def _content_disposition(disposition: str, filename: str) -> str:
    ascii_fallback = re.sub(r"[^A-Za-z0-9._-]+", "_", filename).strip("_") or "document"
    encoded = quote(filename, safe="")
    return f"{disposition}; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}"


def _sanitize_filename_part(text: str) -> str:
    cleaned = re.sub(r'[\\/:*?"<>|\r\n\t]+', "_", text.strip())
    cleaned = re.sub(r"\s+", "_", cleaned)
    return cleaned.strip("_") or "file"


async def save_upload_limited(upload: UploadFile, dest_path: Path, max_bytes: int) -> int:
    """Потоково сохраняет загруженный файл с жестким контролем размера."""
    total = 0
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with dest_path.open("wb") as out:
            while True:
                chunk = await upload.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Файл превышает максимальный размер {MAX_UPLOAD_MB} МБ",
                    )
                out.write(chunk)
    except HTTPException:
        if dest_path.exists():
            dest_path.unlink(missing_ok=True)
        raise
    except Exception as exc:
        if dest_path.exists():
            dest_path.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail=f"Ошибка сохранения файла: {exc}") from exc
    return total


def find_libreoffice() -> str | None:
    """Находит исполняемый файл LibreOffice (soffice)."""
    env_path = os.getenv("LIBREOFFICE_PATH", "").strip()
    if env_path and Path(env_path).is_file():
        return env_path

    for cmd in ("soffice", "libreoffice"):
        found = shutil.which(cmd)
        if found:
            return found

    common_paths = [
        r"C:\Program Files\LibreOffice\program\soffice.exe",
        r"C:\Program Files (x86)\LibreOffice\program\soffice.exe",
        "/Applications/LibreOffice.app/Contents/MacOS/soffice",
        "/usr/bin/soffice",
        "/usr/bin/libreoffice",
    ]
    for p in common_paths:
        if Path(p).is_file():
            return p
    return None


def convert_submission_to_pdf(submission_id: int, raw_rel_path: str, target_pdf_rel_path: str) -> None:
    """Фоновая задача конвертации .doc/.docx в .pdf через LibreOffice."""
    raw_path = _safe_storage_path(raw_rel_path)
    target_pdf_path = BASE_DIR / target_pdf_rel_path

    if not raw_path or not raw_path.is_file():
        with db_session() as conn:
            conn.execute(
                "UPDATE submissions SET pdf_status = 'failed', pdf_error = ? WHERE id = ?",
                ("Исходный файл не найден на сервере.", submission_id),
            )
        return

    soffice = find_libreoffice()
    if not soffice:
        with db_session() as conn:
            conn.execute(
                "UPDATE submissions SET pdf_status = 'failed', pdf_error = ? WHERE id = ?",
                (
                    "LibreOffice (soffice) не найден. Установите LibreOffice или укажите LIBREOFFICE_PATH в .env.",
                    submission_id,
                ),
            )
        return

    try:
        with tempfile.TemporaryDirectory(prefix="labflow_lo_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            profile_dir = tmp_path / "profile"
            out_dir = tmp_path / "out"
            profile_dir.mkdir()
            out_dir.mkdir()

            cmd = [
                soffice,
                "--headless",
                "--nologo",
                "--nofirststartwizard",
                f"-env:UserInstallation={profile_dir.as_uri()}",
                "--convert-to",
                "pdf",
                "--outdir",
                str(out_dir),
                str(raw_path),
            ]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=90,
                check=False,
            )

            expected_pdf = out_dir / f"{raw_path.stem}.pdf"
            if not expected_pdf.is_file():
                pdfs = list(out_dir.glob("*.pdf"))
                if pdfs:
                    expected_pdf = pdfs[0]

            if proc.returncode != 0 or not expected_pdf.is_file():
                err_msg = (proc.stderr or proc.stdout or f"Код возврата {proc.returncode}").strip()
                with db_session() as conn:
                    conn.execute(
                        "UPDATE submissions SET pdf_status = 'failed', pdf_error = ? WHERE id = ?",
                        (err_msg[:500], submission_id),
                    )
                return

            target_pdf_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(expected_pdf), str(target_pdf_path))

        with db_session() as conn:
            # Обновляем только если за время конвертации файл не был перезалит другим
            row = conn.execute(
                "SELECT raw_path FROM submissions WHERE id = ?",
                (submission_id,),
            ).fetchone()
            if row and row["raw_path"] == raw_rel_path:
                conn.execute(
                    """
                    UPDATE submissions
                    SET pdf_status = 'ready', pdf_path = ?, pdf_error = NULL
                    WHERE id = ?
                    """,
                    (target_pdf_rel_path, submission_id),
                )
            else:
                _remove_file_if_exists(target_pdf_rel_path)
    except subprocess.TimeoutExpired:
        with db_session() as conn:
            conn.execute(
                "UPDATE submissions SET pdf_status = 'failed', pdf_error = ? WHERE id = ?",
                ("Превышено время конвертации LibreOffice (90 сек).", submission_id),
            )
    except Exception as exc:
        with db_session() as conn:
            conn.execute(
                "UPDATE submissions SET pdf_status = 'failed', pdf_error = ? WHERE id = ?",
                (f"Ошибка конвертации: {exc}"[:500], submission_id),
            )


# ---------------------------------------------------------------------------
# Pydantic-схемы для JSON API
# ---------------------------------------------------------------------------


class TeacherLoginPayload(BaseModel):
    password: str


class StudentLoginPayload(BaseModel):
    access_code: str


class GroupImportPayload(BaseModel):
    group_name: str
    raw_names: str = ""


class GroupRenamePayload(BaseModel):
    new_name: str


class StudentUpdatePayload(BaseModel):
    full_name: str | None = None
    pin: str | None = None


class VerdictPayload(BaseModel):
    status: str  # 'approved' | 'rework'
    grade: str = ""
    comment: str = ""


# ---------------------------------------------------------------------------
# Маршруты авторизации
# ---------------------------------------------------------------------------


CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
_auth_failures: dict[str, list[float]] = defaultdict(list)


def _normalize_access_code(code: str) -> str:
    return re.sub(r"[\s\-]+", "", (code or "").strip().upper())


def _generate_unique_access_code(conn: Any) -> str:
    while True:
        p1 = "".join(secrets.choice(CODE_ALPHABET) for _ in range(4))
        p2 = "".join(secrets.choice(CODE_ALPHABET) for _ in range(4))
        code = f"{p1}-{p2}"
        norm = p1 + p2
        exists = conn.execute(
            "SELECT 1 FROM students WHERE REPLACE(REPLACE(UPPER(pin), '-', ''), ' ', '') = ? LIMIT 1",
            (norm,),
        ).fetchone()
        if not exists:
            return code


def _check_rate_limit(request: Request) -> str:
    ip = request.client.host if request.client else "unknown"
    now = time.time()
    recent = [ts for ts in _auth_failures[ip] if now - ts < 60.0]
    _auth_failures[ip] = recent
    if len(recent) >= 10:
        raise HTTPException(
            status_code=429,
            detail="Слишком много неудачных попыток входа. Подождите 1 минуту.",
        )
    return ip


def _record_auth_failure(ip: str) -> None:
    _auth_failures[ip].append(time.time())


@app.get("/", response_class=HTMLResponse)
async def root(request: Request):
    if get_teacher_or_none(request):
        return RedirectResponse("/teacher", status_code=302)
    if get_student_or_none(request):
        return RedirectResponse("/student", status_code=302)
    return RedirectResponse("/login", status_code=302)


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    if get_teacher_or_none(request):
        return RedirectResponse("/teacher", status_code=302)
    if get_student_or_none(request):
        return RedirectResponse("/student", status_code=302)

    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={},
    )


@app.get("/admin", response_class=HTMLResponse)
async def admin_login_page(request: Request):
    if get_teacher_or_none(request):
        return RedirectResponse("/teacher", status_code=302)
    return templates.TemplateResponse(
        request=request,
        name="admin_login.html",
        context={},
    )


@app.post("/api/auth/teacher")
async def auth_teacher(request: Request, payload: TeacherLoginPayload):
    ip = _check_rate_limit(request)
    if not secrets.compare_digest(payload.password, TEACHER_PASSWORD):
        _record_auth_failure(ip)
        raise HTTPException(status_code=401, detail="Неверный пароль")
    _auth_failures.pop(ip, None)
    resp = JSONResponse({"ok": True, "redirect": "/teacher"})
    set_session_cookie(resp, {"role": "teacher"})
    return resp


@app.post("/api/auth/student")
async def auth_student(request: Request, payload: StudentLoginPayload):
    ip = _check_rate_limit(request)
    norm_code = _normalize_access_code(payload.access_code)
    if len(norm_code) < 4:
        _record_auth_failure(ip)
        raise HTTPException(status_code=401, detail="Неверный код доступа")

    with db_session() as conn:
        row = conn.execute(
            """
            SELECT id, pin
            FROM students
            WHERE REPLACE(REPLACE(UPPER(pin), '-', ''), ' ', '') = ?
            LIMIT 1
            """,
            (norm_code,),
        ).fetchone()
    if not row or not secrets.compare_digest(norm_code, _normalize_access_code(row["pin"])):
        _record_auth_failure(ip)
        raise HTTPException(status_code=401, detail="Неверный код доступа")
    _auth_failures.pop(ip, None)
    resp = JSONResponse({"ok": True, "redirect": "/student"})
    set_session_cookie(resp, {"role": "student", "student_id": int(row["id"])})
    return resp


@app.get("/logout")
@app.post("/logout")
async def logout():
    resp = RedirectResponse("/login", status_code=302)
    resp.delete_cookie(COOKIE_NAME)
    return resp


# ---------------------------------------------------------------------------
# HTML-страницы преподавателя
# ---------------------------------------------------------------------------


@app.get("/teacher", response_class=HTMLResponse)
async def teacher_review_page(request: Request, submission_id: int | None = None):
    if not get_teacher_or_none(request):
        return RedirectResponse("/admin", status_code=302)
    return templates.TemplateResponse(
        request=request,
        name="teacher_review.html",
        context={
            "active_nav": "review",
            "initial_submission_id": submission_id,
        },
    )


@app.get("/teacher/assignments", response_class=HTMLResponse)
async def teacher_assignments_page(request: Request):
    if not get_teacher_or_none(request):
        return RedirectResponse("/admin", status_code=302)
    return templates.TemplateResponse(
        request=request,
        name="teacher_assignments.html",
        context={
            "active_nav": "assignments",
            "max_upload_mb": MAX_UPLOAD_MB,
        },
    )


@app.get("/teacher/groups", response_class=HTMLResponse)
async def teacher_groups_page(request: Request):
    if not get_teacher_or_none(request):
        return RedirectResponse("/admin", status_code=302)
    return templates.TemplateResponse(
        request=request,
        name="teacher_groups.html",
        context={"active_nav": "groups"},
    )


@app.get("/teacher/matrix", response_class=HTMLResponse)
async def teacher_matrix_page(request: Request):
    if not get_teacher_or_none(request):
        return RedirectResponse("/admin", status_code=302)
    return templates.TemplateResponse(
        request=request,
        name="teacher_matrix.html",
        context={"active_nav": "matrix"},
    )


# ---------------------------------------------------------------------------
# API преподавателя: Конвейер проверки (Split-View)
# ---------------------------------------------------------------------------


@app.get("/api/teacher/review/data")
async def teacher_review_data(
    request: Request,
    discipline: str = "",
    group_name: str = "",
    lesson_date: str = "",
    status: str = "pending",
    q: str = "",
):
    require_teacher_api(request)
    discipline = discipline.strip()
    group_name = group_name.strip()
    lesson_date = lesson_date.strip()
    status = status.strip() or "pending"
    q = q.strip()

    with db_session() as conn:
        # 1. Дисциплины со счетчиками непроверенных работ
        disc_rows = conn.execute(
            """
            SELECT a.discipline AS name,
                   SUM(CASE WHEN s.status = 'pending' THEN 1 ELSE 0 END) AS pending_count,
                   COUNT(s.id) AS total_count
            FROM assignments a
            JOIN submissions s ON s.assignment_id = a.id
            GROUP BY a.discipline
            ORDER BY a.discipline COLLATE NOCASE ASC
            """
        ).fetchall()

        # 2. Группы со счетчиками непроверенных работ (учитываем дисциплину, если выбрана)
        grp_where = []
        grp_params: list[Any] = []
        if discipline:
            grp_where.append("a.discipline = ?")
            grp_params.append(discipline)
        grp_where_sql = f"WHERE {' AND '.join(grp_where)}" if grp_where else ""
        group_rows = conn.execute(
            f"""
            SELECT a.group_name AS name,
                   SUM(CASE WHEN s.status = 'pending' THEN 1 ELSE 0 END) AS pending_count,
                   COUNT(s.id) AS total_count
            FROM assignments a
            JOIN submissions s ON s.assignment_id = a.id
            {grp_where_sql}
            GROUP BY a.group_name
            ORDER BY a.group_name COLLATE NOCASE ASC
            """,
            grp_params,
        ).fetchall()

        # 3. Даты занятий (учитываем дисциплину и группу)
        date_where = []
        date_params: list[Any] = []
        if discipline:
            date_where.append("a.discipline = ?")
            date_params.append(discipline)
        if group_name:
            date_where.append("a.group_name = ?")
            date_params.append(group_name)
        date_where_sql = f"WHERE {' AND '.join(date_where)}" if date_where else ""
        date_rows = conn.execute(
            f"""
            SELECT a.lesson_date AS lesson_date,
                   SUM(CASE WHEN s.status = 'pending' THEN 1 ELSE 0 END) AS pending_count,
                   COUNT(s.id) AS total_count
            FROM assignments a
            JOIN submissions s ON s.assignment_id = a.id
            {date_where_sql}
            GROUP BY a.lesson_date
            ORDER BY a.lesson_date DESC
            """,
            date_params,
        ).fetchall()

        # 4. Базовые условия фильтра (без статуса) для подсчета счетчиков статусов
        base_where = []
        base_params: list[Any] = []
        if discipline:
            base_where.append("a.discipline = ?")
            base_params.append(discipline)
        if group_name:
            base_where.append("a.group_name = ?")
            base_params.append(group_name)
        if lesson_date:
            base_where.append("a.lesson_date = ?")
            base_params.append(lesson_date)
        if q:
            base_where.append("LOWER(st.full_name) LIKE LOWER(?)")
            base_params.append(f"%{q}%")

        base_where_sql = f"WHERE {' AND '.join(base_where)}" if base_where else ""
        counts_row = conn.execute(
            f"""
            SELECT
                COALESCE(SUM(CASE WHEN s.status = 'pending' THEN 1 ELSE 0 END), 0) AS pending,
                COALESCE(SUM(CASE WHEN s.status = 'approved' THEN 1 ELSE 0 END), 0) AS approved,
                COALESCE(SUM(CASE WHEN s.status = 'rework' THEN 1 ELSE 0 END), 0) AS rework,
                COUNT(s.id) AS total
            FROM submissions s
            JOIN assignments a ON a.id = s.assignment_id
            JOIN students st ON st.id = s.student_id
            {base_where_sql}
            """,
            base_params,
        ).fetchone()

        # 5. Список работ по полному фильтру (включая статус)
        list_where = list(base_where)
        list_params = list(base_params)
        if status in ("pending", "approved", "rework"):
            list_where.append("s.status = ?")
            list_params.append(status)

        list_where_sql = f"WHERE {' AND '.join(list_where)}" if list_where else ""
        sub_rows = conn.execute(
            f"""
            SELECT
                s.id,
                s.assignment_id,
                s.student_id,
                s.original_filename,
                s.pdf_status,
                s.pdf_error,
                s.status,
                s.grade,
                s.comment,
                s.submitted_at,
                s.reviewed_at,
                st.full_name AS student_name,
                st.group_name AS group_name,
                a.discipline AS discipline,
                a.lesson_date AS lesson_date,
                a.title AS assignment_title
            FROM submissions s
            JOIN assignments a ON a.id = s.assignment_id
            JOIN students st ON st.id = s.student_id
            {list_where_sql}
            ORDER BY
                CASE s.status WHEN 'pending' THEN 0 WHEN 'rework' THEN 1 ELSE 2 END,
                a.lesson_date DESC,
                s.submitted_at ASC,
                st.full_name COLLATE NOCASE ASC
            """,
            list_params,
        ).fetchall()

    return {
        "disciplines": [dict(r) for r in disc_rows],
        "groups": [dict(r) for r in group_rows],
        "lesson_dates": [dict(r) for r in date_rows],
        "status_counts": {
            "pending": counts_row["pending"] if counts_row else 0,
            "approved": counts_row["approved"] if counts_row else 0,
            "rework": counts_row["rework"] if counts_row else 0,
            "all": counts_row["total"] if counts_row else 0,
        },
        "submissions": [dict(r) for r in sub_rows],
    }


@app.get("/api/teacher/submissions/{submission_id}")
async def teacher_submission_detail(request: Request, submission_id: int):
    require_teacher_api(request)
    with db_session() as conn:
        row = conn.execute(
            """
            SELECT
                s.id, s.assignment_id, s.student_id, s.original_filename,
                s.pdf_status, s.pdf_error, s.status, s.grade, s.comment,
                s.submitted_at, s.reviewed_at,
                st.full_name AS student_name, st.group_name AS group_name,
                a.discipline AS discipline, a.lesson_date AS lesson_date,
                a.title AS assignment_title
            FROM submissions s
            JOIN assignments a ON a.id = s.assignment_id
            JOIN students st ON st.id = s.student_id
            WHERE s.id = ?
            """,
            (submission_id,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Отчет не найден")
    return dict(row)


@app.get("/api/teacher/submissions/{submission_id}/pdf")
async def teacher_submission_pdf(request: Request, submission_id: int):
    require_teacher_api(request)
    with db_session() as conn:
        row = conn.execute(
            """
            SELECT s.pdf_path, s.pdf_status, s.original_filename, st.full_name, a.lesson_date
            FROM submissions s
            JOIN students st ON st.id = s.student_id
            JOIN assignments a ON a.id = s.assignment_id
            WHERE s.id = ?
            """,
            (submission_id,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Отчет не найден")
    if row["pdf_status"] != "ready" or not row["pdf_path"]:
        raise HTTPException(status_code=409, detail="PDF еще не готов")

    pdf_file = _safe_storage_path(row["pdf_path"])
    if not pdf_file or not pdf_file.is_file():
        raise HTTPException(status_code=404, detail="PDF-файл отсутствует на диске")

    surname = _sanitize_filename_part(row["full_name"].split()[0])
    download_name = f"{surname}_{row['lesson_date']}.pdf"
    return FileResponse(
        path=str(pdf_file),
        media_type="application/pdf",
        headers={"Content-Disposition": _content_disposition("inline", download_name)},
    )


@app.get("/api/teacher/submissions/{submission_id}/raw")
async def teacher_submission_raw(request: Request, submission_id: int):
    require_teacher_api(request)
    with db_session() as conn:
        row = conn.execute(
            "SELECT raw_path, pdf_path, original_filename FROM submissions WHERE id = ?",
            (submission_id,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Отчет не найден")

    target = _safe_storage_path(row["raw_path"]) or _safe_storage_path(row["pdf_path"])
    if not target or not target.is_file():
        raise HTTPException(status_code=404, detail="Файл отсутствует на диске")

    return FileResponse(
        path=str(target),
        media_type="application/octet-stream",
        headers={"Content-Disposition": _content_disposition("attachment", row["original_filename"])},
    )


@app.post("/api/teacher/submissions/{submission_id}/verdict")
async def teacher_save_verdict(request: Request, submission_id: int, payload: VerdictPayload):
    require_teacher_api(request)
    if payload.status not in ("approved", "rework"):
        raise HTTPException(status_code=400, detail="Недопустимый статус")
    grade = payload.grade.strip()
    if grade not in VALID_GRADES:
        raise HTTPException(status_code=400, detail="Недопустимая оценка")

    if payload.status == "rework" and not grade:
        grade_to_save = None
    else:
        grade_to_save = grade or None

    with db_session() as conn:
        cur = conn.execute(
            """
            UPDATE submissions
            SET status = ?,
                grade = ?,
                comment = ?,
                reviewed_at = datetime('now', 'localtime')
            WHERE id = ?
            """,
            (payload.status, grade_to_save, payload.comment.strip(), submission_id),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Отчет не найден")

    return {"ok": True, "submission_id": submission_id, "status": payload.status, "grade": grade_to_save}


# ---------------------------------------------------------------------------
# API преподавателя: Контингент (Группы, массовый импорт, PIN-коды)
# ---------------------------------------------------------------------------


@app.get("/api/teacher/groups")
async def teacher_list_groups(request: Request):
    require_teacher_api(request)
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT
                g.name AS group_name,
                COUNT(DISTINCT st.id) AS student_count,
                COALESCE(SUM(CASE WHEN sub.status = 'pending' THEN 1 ELSE 0 END), 0) AS pending_count
            FROM groups g
            LEFT JOIN students st ON st.group_name = g.name
            LEFT JOIN submissions sub ON sub.student_id = st.id
            GROUP BY g.name
            ORDER BY g.name COLLATE NOCASE ASC
            """
        ).fetchall()
    return {"groups": [dict(r) for r in rows]}


@app.post("/api/teacher/groups/import")
async def teacher_import_group(request: Request, payload: GroupImportPayload):
    require_teacher_api(request)
    group_name = payload.group_name.strip()
    if not group_name:
        raise HTTPException(status_code=400, detail="Укажите название группы")

    lines = (payload.raw_names or "").splitlines()
    parsed_names: list[str] = []
    seen_in_batch: set[str] = set()
    for line in lines:
        # Убираем необязательную нумерацию списка ("1. ", "1) ") и склеиваем столбцы Excel
        cleaned_line = re.sub(r"^\d+[\.\)]\s+", "", line.strip())
        parts = [p.strip() for p in re.split(r"\t+", cleaned_line) if p.strip()]
        name = re.sub(r"\s+", " ", " ".join(parts)).strip()
        if not name:
            continue
        key = name.casefold()
        if key in seen_in_batch:
            continue
        seen_in_batch.add(key)
        parsed_names.append(name)

    created: list[dict[str, Any]] = []
    skipped: list[str] = []

    with db_session() as conn:
        conn.execute("INSERT OR IGNORE INTO groups (name) VALUES (?)", (group_name,))
        existing_rows = conn.execute(
            "SELECT full_name FROM students WHERE group_name = ?",
            (group_name,),
        ).fetchall()
        existing_names = {r["full_name"].casefold() for r in existing_rows}

        for full_name in parsed_names:
            if full_name.casefold() in existing_names:
                skipped.append(full_name)
                continue
            pin = _generate_unique_access_code(conn)
            cur = conn.execute(
                "INSERT INTO students (group_name, full_name, pin) VALUES (?, ?, ?)",
                (group_name, full_name, pin),
            )
            created.append(
                {
                    "id": cur.lastrowid,
                    "group_name": group_name,
                    "full_name": full_name,
                    "pin": pin,
                }
            )
            existing_names.add(full_name.casefold())

    return {
        "ok": True,
        "group_name": group_name,
        "created": created,
        "skipped": skipped,
    }


@app.get("/api/teacher/groups/{group_name}/students")
async def teacher_group_students(request: Request, group_name: str):
    require_teacher_api(request)
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT id, group_name, full_name, pin, created_at
            FROM students
            WHERE group_name = ?
            ORDER BY full_name COLLATE NOCASE ASC
            """,
            (group_name.strip(),),
        ).fetchall()
    return {"group_name": group_name.strip(), "students": [dict(r) for r in rows]}


@app.get("/api/teacher/groups/{group_name}/export-pins")
async def teacher_export_group_pins(request: Request, group_name: str):
    require_teacher_api(request)
    gname = group_name.strip()
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT group_name, full_name, pin
            FROM students
            WHERE group_name = ?
            ORDER BY full_name COLLATE NOCASE ASC
            """,
            (gname,),
        ).fetchall()
    if not rows:
        raise HTTPException(status_code=404, detail="В группе нет студентов")

    buf = io.StringIO()
    # UTF-8 BOM для корректного открытия кириллицы в Excel
    buf.write("\ufeff")
    writer = csv.writer(buf, delimiter=";", lineterminator="\r\n")
    writer.writerow(["Группа", "Студент", "Код доступа"])
    for r in rows:
        writer.writerow([r["group_name"], r["full_name"], r["pin"]])

    filename = f"PIN_{_sanitize_filename_part(gname)}.csv"
    return Response(
        content=buf.getvalue().encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": _content_disposition("attachment", filename)},
    )


@app.patch("/api/teacher/groups/{group_name}")
async def teacher_rename_group(request: Request, group_name: str, payload: GroupRenamePayload):
    require_teacher_api(request)
    old_name = group_name.strip()
    new_name = payload.new_name.strip()
    if not new_name:
        raise HTTPException(status_code=400, detail="Укажите новое название группы")
    if old_name == new_name:
        return {"ok": True, "group_name": new_name}

    with db_session() as conn:
        exists_new = conn.execute("SELECT 1 FROM groups WHERE name = ?", (new_name,)).fetchone()
        if exists_new:
            raise HTTPException(status_code=409, detail="Группа с таким названием уже существует")
        cur = conn.execute("UPDATE groups SET name = ? WHERE name = ?", (new_name, old_name))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Группа не найдена")
        conn.execute("UPDATE students SET group_name = ? WHERE group_name = ?", (new_name, old_name))
        conn.execute("UPDATE assignments SET group_name = ? WHERE group_name = ?", (new_name, old_name))
    return {"ok": True, "group_name": new_name}


@app.patch("/api/teacher/students/{student_id}")
async def teacher_update_student(request: Request, student_id: int, payload: StudentUpdatePayload):
    require_teacher_api(request)
    with db_session() as conn:
        row = conn.execute(
            "SELECT id, group_name, full_name, pin FROM students WHERE id = ?",
            (student_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Студент не найден")

        new_name = row["full_name"] if payload.full_name is None else re.sub(r"\s+", " ", payload.full_name.strip())
        new_pin = row["pin"] if payload.pin is None else payload.pin.strip().upper()

        if not new_name:
            raise HTTPException(status_code=400, detail="Имя не может быть пустым")
        norm_new_pin = _normalize_access_code(new_pin)
        if not re.match(r"^[A-Z0-9]{4,24}$", norm_new_pin):
            raise HTTPException(status_code=400, detail="Код доступа должен содержать 4–24 буквы/цифры")

        dup_code = conn.execute(
            """
            SELECT 1 FROM students
            WHERE REPLACE(REPLACE(UPPER(pin), '-', ''), ' ', '') = ? AND id != ?
            LIMIT 1
            """,
            (norm_new_pin, student_id),
        ).fetchone()
        if dup_code:
            raise HTTPException(status_code=409, detail="Такой код доступа уже используется другим студентом")

        try:
            conn.execute(
                "UPDATE students SET full_name = ?, pin = ? WHERE id = ?",
                (new_name, new_pin, student_id),
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=409, detail="Студент с таким именем уже есть в группе") from exc

    return {"ok": True, "id": student_id, "full_name": new_name, "pin": new_pin}


@app.post("/api/teacher/students/{student_id}/reset-pin")
async def teacher_reset_student_pin(request: Request, student_id: int):
    require_teacher_api(request)
    with db_session() as conn:
        new_pin = _generate_unique_access_code(conn)
        cur = conn.execute(
            "UPDATE students SET pin = ? WHERE id = ?",
            (new_pin, student_id),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Студент не найден")
    return {"ok": True, "student_id": student_id, "pin": new_pin}


@app.delete("/api/teacher/students/{student_id}")
async def teacher_delete_student(request: Request, student_id: int):
    require_teacher_api(request)
    with db_session() as conn:
        files = conn.execute(
            "SELECT raw_path, pdf_path FROM submissions WHERE student_id = ?",
            (student_id,),
        ).fetchall()
        cur = conn.execute("DELETE FROM students WHERE id = ?", (student_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Студент не найден")
    for f in files:
        _remove_file_if_exists(f["raw_path"])
        _remove_file_if_exists(f["pdf_path"])
    return {"ok": True}


@app.delete("/api/teacher/groups/{group_name}")
async def teacher_delete_group(request: Request, group_name: str):
    require_teacher_api(request)
    gname = group_name.strip()
    with db_session() as conn:
        sub_files = conn.execute(
            """
            SELECT sub.raw_path, sub.pdf_path
            FROM submissions sub
            JOIN students st ON st.id = sub.student_id
            WHERE st.group_name = ?
            """,
            (gname,),
        ).fetchall()
        assign_rows = conn.execute(
            "SELECT id, source_path FROM assignments WHERE group_name = ?",
            (gname,),
        ).fetchall()
        conn.execute("DELETE FROM assignments WHERE group_name = ?", (gname,))
        conn.execute("DELETE FROM students WHERE group_name = ?", (gname,))
        conn.execute("DELETE FROM groups WHERE name = ?", (gname,))
        # Удаляем исходники заданий только если их больше никто не использует
        for ar in assign_rows:
            if ar["source_path"]:
                still_used = conn.execute(
                    "SELECT 1 FROM assignments WHERE source_path = ? LIMIT 1",
                    (ar["source_path"],),
                ).fetchone()
                if not still_used:
                    _remove_file_if_exists(ar["source_path"])
    for f in sub_files:
        _remove_file_if_exists(f["raw_path"])
        _remove_file_if_exists(f["pdf_path"])
    return {"ok": True}


# ---------------------------------------------------------------------------
# API преподавателя: Задания
# ---------------------------------------------------------------------------


@app.get("/api/teacher/assignments")
async def teacher_list_assignments(request: Request):
    require_teacher_api(request)
    with db_session() as conn:
        groups = [
            r["name"]
            for r in conn.execute(
                "SELECT name FROM groups ORDER BY name COLLATE NOCASE ASC"
            ).fetchall()
        ]
        disciplines = [
            r["discipline"]
            for r in conn.execute(
                "SELECT DISTINCT discipline FROM assignments ORDER BY discipline COLLATE NOCASE ASC"
            ).fetchall()
        ]
        assignments = [
            dict(r)
            for r in conn.execute(
                """
                SELECT
                    a.*,
                    COUNT(s.id) AS total_submissions,
                    COALESCE(SUM(CASE WHEN s.status = 'pending' THEN 1 ELSE 0 END), 0) AS pending_submissions,
                    COALESCE(SUM(CASE WHEN s.status = 'approved' THEN 1 ELSE 0 END), 0) AS approved_submissions
                FROM assignments a
                LEFT JOIN submissions s ON s.assignment_id = a.id
                GROUP BY a.id
                ORDER BY a.lesson_date DESC, a.id DESC
                """
            ).fetchall()
        ]
    return {"groups": groups, "disciplines": disciplines, "assignments": assignments}


@app.post("/api/teacher/assignments")
async def teacher_create_assignment(
    request: Request,
    discipline: str = Form(...),
    groups: list[str] = Form(...),
    lesson_date: str = Form(...),
    title: str = Form(...),
    description: str = Form(""),
    source_file: UploadFile | None = File(None),
):
    require_teacher_api(request)
    discipline_clean = discipline.strip()
    title_clean = title.strip()
    lesson_date_clean = lesson_date.strip()
    selected_groups = sorted({g.strip() for g in groups if g.strip()})

    if not discipline_clean or not title_clean or not lesson_date_clean:
        raise HTTPException(status_code=400, detail="Заполните дисциплину, дату и название задания")
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", lesson_date_clean):
        raise HTTPException(status_code=400, detail="Некорректный формат даты (ожидается ГГГГ-ММ-ДД)")
    if not selected_groups:
        raise HTTPException(status_code=400, detail="Выберите хотя бы одну группу")

    source_filename: str | None = None
    source_rel_path: str | None = None

    if source_file and source_file.filename:
        orig_name = Path(source_file.filename).name
        ext = Path(orig_name).suffix.lower()
        if ext not in ALLOWED_ASSIGNMENT_EXTS:
            raise HTTPException(
                status_code=400,
                detail=f"Недопустимый формат файла задания ({ext}). Разрешены: {', '.join(sorted(ALLOWED_ASSIGNMENT_EXTS))}",
            )
        stored_name = f"{uuid.uuid4().hex}{ext}"
        dest = ASSIGNMENTS_DIR / stored_name
        await save_upload_limited(source_file, dest, MAX_UPLOAD_BYTES)
        source_filename = orig_name
        source_rel_path = str(dest.relative_to(BASE_DIR))

    created_ids: list[int] = []
    with db_session() as conn:
        for grp in selected_groups:
            cur = conn.execute(
                """
                INSERT INTO assignments
                    (discipline, group_name, lesson_date, title, description, source_filename, source_path)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    discipline_clean,
                    grp,
                    lesson_date_clean,
                    title_clean,
                    description.strip(),
                    source_filename,
                    source_rel_path,
                ),
            )
            created_ids.append(cur.lastrowid)

    return {"ok": True, "created_ids": created_ids, "groups_count": len(created_ids)}


@app.patch("/api/teacher/assignments/{assignment_id}")
async def teacher_update_assignment(
    request: Request,
    assignment_id: int,
    discipline: str = Form(...),
    lesson_date: str = Form(...),
    title: str = Form(...),
    description: str = Form(""),
    remove_source: bool = Form(False),
    source_file: UploadFile | None = File(None),
):
    require_teacher_api(request)
    discipline_clean = discipline.strip()
    title_clean = title.strip()
    lesson_date_clean = lesson_date.strip()

    if not discipline_clean or not title_clean or not lesson_date_clean:
        raise HTTPException(status_code=400, detail="Заполните дисциплину, дату и название задания")
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", lesson_date_clean):
        raise HTTPException(status_code=400, detail="Некорректный формат даты (ожидается ГГГГ-ММ-ДД)")

    with db_session() as conn:
        existing = conn.execute(
            "SELECT source_filename, source_path FROM assignments WHERE id = ?",
            (assignment_id,),
        ).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Задание не найдено")

    new_source_filename = existing["source_filename"]
    new_source_path = existing["source_path"]
    old_to_cleanup: str | None = None

    if source_file and source_file.filename:
        orig_name = Path(source_file.filename).name
        ext = Path(orig_name).suffix.lower()
        if ext not in ALLOWED_ASSIGNMENT_EXTS:
            raise HTTPException(
                status_code=400,
                detail=f"Недопустимый формат файла ({ext})",
            )
        stored_name = f"{uuid.uuid4().hex}{ext}"
        dest = ASSIGNMENTS_DIR / stored_name
        await save_upload_limited(source_file, dest, MAX_UPLOAD_BYTES)
        old_to_cleanup = existing["source_path"]
        new_source_filename = orig_name
        new_source_path = str(dest.relative_to(BASE_DIR))
    elif remove_source:
        old_to_cleanup = existing["source_path"]
        new_source_filename = None
        new_source_path = None

    with db_session() as conn:
        conn.execute(
            """
            UPDATE assignments
            SET discipline = ?, lesson_date = ?, title = ?, description = ?,
                source_filename = ?, source_path = ?
            WHERE id = ?
            """,
            (
                discipline_clean,
                lesson_date_clean,
                title_clean,
                description.strip(),
                new_source_filename,
                new_source_path,
                assignment_id,
            ),
        )
        if old_to_cleanup and old_to_cleanup != new_source_path:
            still_used = conn.execute(
                "SELECT 1 FROM assignments WHERE source_path = ? LIMIT 1",
                (old_to_cleanup,),
            ).fetchone()
            if not still_used:
                _remove_file_if_exists(old_to_cleanup)

    return {"ok": True}


@app.delete("/api/teacher/assignments/{assignment_id}")
async def teacher_delete_assignment(request: Request, assignment_id: int):
    require_teacher_api(request)
    with db_session() as conn:
        row = conn.execute(
            "SELECT source_path FROM assignments WHERE id = ?",
            (assignment_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Задание не найдено")

        sub_files = conn.execute(
            "SELECT raw_path, pdf_path FROM submissions WHERE assignment_id = ?",
            (assignment_id,),
        ).fetchall()
        conn.execute("DELETE FROM assignments WHERE id = ?", (assignment_id,))

        if row["source_path"]:
            still_used = conn.execute(
                "SELECT 1 FROM assignments WHERE source_path = ? LIMIT 1",
                (row["source_path"],),
            ).fetchone()
            if not still_used:
                _remove_file_if_exists(row["source_path"])

    for sf in sub_files:
        _remove_file_if_exists(sf["raw_path"])
        _remove_file_if_exists(sf["pdf_path"])

    return {"ok": True}


# ---------------------------------------------------------------------------
# API преподавателя: Сводная матрица и экспорт ZIP
# ---------------------------------------------------------------------------


@app.get("/api/teacher/matrix")
async def teacher_matrix_data(
    request: Request,
    group_name: str = "",
    discipline: str = "",
):
    require_teacher_api(request)
    with db_session() as conn:
        groups = [
            r["name"]
            for r in conn.execute(
                "SELECT name FROM groups ORDER BY name COLLATE NOCASE ASC"
            ).fetchall()
        ]
        disciplines = [
            r["discipline"]
            for r in conn.execute(
                "SELECT DISTINCT discipline FROM assignments ORDER BY discipline COLLATE NOCASE ASC"
            ).fetchall()
        ]

        selected_group = group_name.strip() or (groups[0] if groups else "")
        selected_discipline = discipline.strip() or (disciplines[0] if disciplines else "")

        if not selected_group or not selected_discipline:
            return {
                "groups": groups,
                "disciplines": disciplines,
                "selected_group": selected_group,
                "selected_discipline": selected_discipline,
                "students": [],
                "assignments": [],
                "cells": {},
            }

        students = [
            dict(r)
            for r in conn.execute(
                """
                SELECT id, full_name
                FROM students
                WHERE group_name = ?
                ORDER BY full_name COLLATE NOCASE ASC
                """,
                (selected_group,),
            ).fetchall()
        ]

        assignments = [
            dict(r)
            for r in conn.execute(
                """
                SELECT id, lesson_date, title
                FROM assignments
                WHERE group_name = ? AND discipline = ?
                ORDER BY lesson_date ASC, id ASC
                """,
                (selected_group, selected_discipline),
            ).fetchall()
        ]

        sub_rows = conn.execute(
            """
            SELECT
                s.id AS submission_id,
                s.student_id,
                s.assignment_id,
                s.status,
                s.grade,
                s.comment,
                s.pdf_status
            FROM submissions s
            JOIN assignments a ON a.id = s.assignment_id
            WHERE a.group_name = ? AND a.discipline = ?
            """,
            (selected_group, selected_discipline),
        ).fetchall()

        cells: dict[str, dict[str, Any]] = {}
        for r in sub_rows:
            cells[f"{r['student_id']}_{r['assignment_id']}"] = dict(r)

    return {
        "groups": groups,
        "disciplines": disciplines,
        "selected_group": selected_group,
        "selected_discipline": selected_discipline,
        "students": students,
        "assignments": assignments,
        "cells": cells,
    }


@app.get("/api/teacher/export-zip")
async def teacher_export_zip(
    request: Request,
    group_name: str = Query(..., min_length=1),
    discipline: str = Query(..., min_length=1),
):
    require_teacher_api(request)
    gname = group_name.strip()
    disc = discipline.strip()

    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT
                st.full_name,
                a.lesson_date,
                s.pdf_path,
                s.pdf_status
            FROM submissions s
            JOIN students st ON st.id = s.student_id
            JOIN assignments a ON a.id = s.assignment_id
            WHERE a.group_name = ?
              AND a.discipline = ?
              AND s.status = 'approved'
              AND s.pdf_status = 'ready'
              AND s.pdf_path IS NOT NULL
            ORDER BY st.full_name COLLATE NOCASE ASC, a.lesson_date ASC
            """,
            (gname, disc),
        ).fetchall()

    valid_entries: list[tuple[Path, str]] = []
    used_names: dict[str, int] = {}

    for r in rows:
        pdf_file = _safe_storage_path(r["pdf_path"])
        if not pdf_file or not pdf_file.is_file():
            continue
        surname = _sanitize_filename_part(r["full_name"].split()[0])
        base_arc_name = f"{surname}_{r['lesson_date']}"
        count = used_names.get(base_arc_name, 0) + 1
        used_names[base_arc_name] = count
        arc_name = f"{base_arc_name}.pdf" if count == 1 else f"{base_arc_name}_{count}.pdf"
        valid_entries.append((pdf_file, arc_name))

    if not valid_entries:
        raise HTTPException(
            status_code=404,
            detail="Нет зачтенных PDF-отчетов для выбранной группы и дисциплины",
        )

    spooled = tempfile.SpooledTemporaryFile(max_size=10 * 1024 * 1024)
    with zipfile.ZipFile(spooled, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path, arc_name in valid_entries:
            zf.write(file_path, arcname=arc_name)
    spooled.seek(0)

    def iter_zip():
        try:
            while True:
                chunk = spooled.read(65536)
                if not chunk:
                    break
                yield chunk
        finally:
            spooled.close()

    zip_name = f"{_sanitize_filename_part(gname)}_{_sanitize_filename_part(disc)}.zip"
    return StreamingResponse(
        iter_zip(),
        media_type="application/zip",
        headers={"Content-Disposition": _content_disposition("attachment", zip_name)},
    )


# ---------------------------------------------------------------------------
# Маршруты студента
# ---------------------------------------------------------------------------


@app.get("/student", response_class=HTMLResponse)
async def student_dashboard(request: Request):
    student = get_student_or_none(request)
    if not student:
        return RedirectResponse("/login", status_code=302)
    return templates.TemplateResponse(
        request=request,
        name="student_dashboard.html",
        context={
            "student": student,
            "max_upload_mb": MAX_UPLOAD_MB,
        },
    )


@app.get("/api/student/assignments")
async def student_list_assignments(request: Request, discipline: str = ""):
    student = require_student_api(request)
    disc_filter = discipline.strip()

    with db_session() as conn:
        disciplines = [
            r["discipline"]
            for r in conn.execute(
                """
                SELECT DISTINCT discipline
                FROM assignments
                WHERE group_name = ?
                ORDER BY discipline COLLATE NOCASE ASC
                """,
                (student["group_name"],),
            ).fetchall()
        ]

        params: list[Any] = [student["id"], student["group_name"]]
        disc_sql = ""
        if disc_filter:
            disc_sql = "AND a.discipline = ?"
            params.append(disc_filter)

        rows = conn.execute(
            f"""
            SELECT
                a.id,
                a.discipline,
                a.group_name,
                a.lesson_date,
                a.title,
                a.description,
                a.source_filename,
                s.id AS submission_id,
                s.original_filename AS sub_filename,
                s.pdf_status AS sub_pdf_status,
                s.pdf_error AS sub_pdf_error,
                s.status AS sub_status,
                s.grade AS sub_grade,
                s.comment AS sub_comment,
                s.submitted_at AS sub_submitted_at,
                s.reviewed_at AS sub_reviewed_at
            FROM assignments a
            LEFT JOIN submissions s
                ON s.assignment_id = a.id AND s.student_id = ?
            WHERE a.group_name = ? {disc_sql}
            ORDER BY a.lesson_date DESC, a.id DESC
            """,
            params,
        ).fetchall()

    return {
        "disciplines": disciplines,
        "assignments": [dict(r) for r in rows],
    }


@app.get("/api/assignments/{assignment_id}/download")
async def download_assignment_source(request: Request, assignment_id: int):
    teacher = get_teacher_or_none(request)
    student = None if teacher else get_student_or_none(request)
    if not teacher and not student:
        raise HTTPException(status_code=401, detail="Требуется авторизация")

    with db_session() as conn:
        row = conn.execute(
            "SELECT group_name, source_filename, source_path FROM assignments WHERE id = ?",
            (assignment_id,),
        ).fetchone()
    if not row or not row["source_path"]:
        raise HTTPException(status_code=404, detail="Файл методички не прикреплен")
    if student and row["group_name"] != student["group_name"]:
        raise HTTPException(status_code=403, detail="Нет доступа к заданию другой группы")

    src_file = _safe_storage_path(row["source_path"])
    if not src_file or not src_file.is_file():
        raise HTTPException(status_code=404, detail="Файл отсутствует на сервере")

    return FileResponse(
        path=str(src_file),
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": _content_disposition(
                "attachment", row["source_filename"] or src_file.name
            )
        },
    )


@app.post("/api/student/assignments/{assignment_id}/submit")
async def student_submit_report(
    request: Request,
    assignment_id: int,
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
):
    student = require_student_api(request)

    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_UPLOAD_BYTES + 1024 * 64:
                raise HTTPException(
                    status_code=413,
                    detail=f"Размер файла превышает лимит {MAX_UPLOAD_MB} МБ",
                )
        except ValueError:
            pass

    if not file.filename:
        raise HTTPException(status_code=400, detail="Файл не выбран")
    orig_name = Path(file.filename).name
    ext = Path(orig_name).suffix.lower()
    if ext not in ALLOWED_SUBMISSION_EXTS:
        raise HTTPException(
            status_code=400,
            detail="Допускаются только файлы .pdf, .docx или .doc",
        )

    with db_session() as conn:
        assign = conn.execute(
            "SELECT id, group_name FROM assignments WHERE id = ?",
            (assignment_id,),
        ).fetchone()
        if not assign:
            raise HTTPException(status_code=404, detail="Задание не найдено")
        if assign["group_name"] != student["group_name"]:
            raise HTTPException(status_code=403, detail="Задание относится к другой группе")

        existing = conn.execute(
            "SELECT id, status, raw_path, pdf_path FROM submissions WHERE assignment_id = ? AND student_id = ?",
            (assignment_id, student["id"]),
        ).fetchone()
        if existing and existing["status"] == "approved":
            raise HTTPException(
                status_code=400,
                detail="Работа уже зачтена преподавателем, повторная отправка невозможна",
            )

    file_id = uuid.uuid4().hex
    raw_rel: str | None = None
    pdf_rel: str | None = None

    if ext == ".pdf":
        dest = SUBMISSIONS_PDF_DIR / f"{file_id}.pdf"
        await save_upload_limited(file, dest, MAX_UPLOAD_BYTES)
        pdf_rel = str(dest.relative_to(BASE_DIR))
        pdf_status = "ready"
        target_pdf_rel = pdf_rel
    else:
        dest = SUBMISSIONS_RAW_DIR / f"{file_id}{ext}"
        await save_upload_limited(file, dest, MAX_UPLOAD_BYTES)
        raw_rel = str(dest.relative_to(BASE_DIR))
        pdf_status = "converting"
        target_pdf_rel = str((SUBMISSIONS_PDF_DIR / f"{file_id}.pdf").relative_to(BASE_DIR))

    old_raw = existing["raw_path"] if existing else None
    old_pdf = existing["pdf_path"] if existing else None

    with db_session() as conn:
        if existing:
            conn.execute(
                """
                UPDATE submissions
                SET original_filename = ?,
                    raw_path = ?,
                    pdf_path = ?,
                    pdf_status = ?,
                    pdf_error = NULL,
                    status = 'pending',
                    grade = NULL,
                    comment = '',
                    submitted_at = datetime('now', 'localtime'),
                    reviewed_at = NULL
                WHERE id = ?
                """,
                (orig_name, raw_rel, pdf_rel, pdf_status, existing["id"]),
            )
            submission_id = int(existing["id"])
        else:
            cur = conn.execute(
                """
                INSERT INTO submissions
                    (assignment_id, student_id, original_filename, raw_path, pdf_path, pdf_status, status)
                VALUES (?, ?, ?, ?, ?, ?, 'pending')
                """,
                (assignment_id, student["id"], orig_name, raw_rel, pdf_rel, pdf_status),
            )
            submission_id = int(cur.lastrowid)

    # Удаляем старые файлы после успешной записи новой версии в БД
    _remove_file_if_exists(old_raw)
    _remove_file_if_exists(old_pdf)

    if pdf_status == "converting" and raw_rel:
        background_tasks.add_task(convert_submission_to_pdf, submission_id, raw_rel, target_pdf_rel)

    return {
        "ok": True,
        "submission_id": submission_id,
        "pdf_status": pdf_status,
        "original_filename": orig_name,
    }


@app.get("/api/student/submissions/{submission_id}/pdf")
async def student_own_pdf(request: Request, submission_id: int):
    student = require_student_api(request)
    with db_session() as conn:
        row = conn.execute(
            "SELECT student_id, pdf_path, pdf_status, original_filename FROM submissions WHERE id = ?",
            (submission_id,),
        ).fetchone()
    if not row or row["student_id"] != student["id"]:
        raise HTTPException(status_code=404, detail="Отчет не найден")
    if row["pdf_status"] != "ready" or not row["pdf_path"]:
        raise HTTPException(status_code=409, detail="PDF еще формируется")
    pdf_file = _safe_storage_path(row["pdf_path"])
    if not pdf_file or not pdf_file.is_file():
        raise HTTPException(status_code=404, detail="PDF-файл отсутствует")
    return FileResponse(
        path=str(pdf_file),
        media_type="application/pdf",
        headers={"Content-Disposition": _content_disposition("inline", row["original_filename"] + ".pdf")},
    )
