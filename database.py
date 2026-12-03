"""
Модуль базы данных SQLite для платформы LabFlow.
Оптимизирован под быструю фильтрацию (100–300+ студентов) через WAL-режим и индексы.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("LABFLOW_DB_PATH", str(BASE_DIR / "labflow.db")))


def get_connection() -> sqlite3.Connection:
    """Создает подключение к SQLite с настройками производительности и целостности."""
    conn = sqlite3.connect(DB_PATH, timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA temp_store = MEMORY;")
    conn.execute("PRAGMA cache_size = -16000;")  # ~16 MB кэша страниц
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


@contextmanager
def db_session() -> Iterator[sqlite3.Connection]:
    """Контекстный менеджер транзакции SQLite с автоматическим commit/rollback и закрытием."""
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    """Инициализирует таблицы и индексы, если база данных еще не создана."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with db_session() as conn:
        conn.executescript(
            """
            -- Таблица учебных групп
            CREATE TABLE IF NOT EXISTS groups (
                name TEXT PRIMARY KEY,
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
            );

            -- Таблица студентов (группа + ФИО + 4-значный PIN)
            CREATE TABLE IF NOT EXISTS students (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                group_name TEXT NOT NULL,
                full_name TEXT NOT NULL,
                pin TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
                UNIQUE(group_name, full_name)
            );

            -- Таблица заданий (по одной записи на каждую выбранную группу)
            CREATE TABLE IF NOT EXISTS assignments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                discipline TEXT NOT NULL,
                group_name TEXT NOT NULL,
                lesson_date TEXT NOT NULL, -- Формат YYYY-MM-DD
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                source_filename TEXT DEFAULT NULL,
                source_path TEXT DEFAULT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
            );

            -- Таблица сданных отчетов студентов
            CREATE TABLE IF NOT EXISTS submissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                assignment_id INTEGER NOT NULL,
                student_id INTEGER NOT NULL,
                original_filename TEXT NOT NULL,
                raw_path TEXT DEFAULT NULL,
                pdf_path TEXT DEFAULT NULL,
                pdf_status TEXT NOT NULL DEFAULT 'ready'
                    CHECK (pdf_status IN ('ready', 'converting', 'failed')),
                pdf_error TEXT DEFAULT NULL,
                status TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'approved', 'rework')),
                grade TEXT DEFAULT NULL,
                comment TEXT NOT NULL DEFAULT '',
                submitted_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
                reviewed_at TEXT DEFAULT NULL,
                FOREIGN KEY (assignment_id) REFERENCES assignments(id) ON DELETE CASCADE,
                FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE,
                UNIQUE(assignment_id, student_id)
            );

            -- Обязательные индексы для мгновенной выборки по большому потоку
            CREATE INDEX IF NOT EXISTS idx_students_group_name
                ON students(group_name);
            CREATE INDEX IF NOT EXISTS idx_students_group_fullname
                ON students(group_name, full_name);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_students_pin
                ON students(pin);

            CREATE INDEX IF NOT EXISTS idx_assignments_group_name
                ON assignments(group_name);
            CREATE INDEX IF NOT EXISTS idx_assignments_lesson_date
                ON assignments(lesson_date);
            CREATE INDEX IF NOT EXISTS idx_assignments_discipline
                ON assignments(discipline);
            CREATE INDEX IF NOT EXISTS idx_assignments_group_date
                ON assignments(group_name, lesson_date DESC);

            CREATE INDEX IF NOT EXISTS idx_submissions_status
                ON submissions(status);
            CREATE INDEX IF NOT EXISTS idx_submissions_student_id
                ON submissions(student_id);
            CREATE INDEX IF NOT EXISTS idx_submissions_assignment_id
                ON submissions(assignment_id);
            CREATE INDEX IF NOT EXISTS idx_submissions_status_assignment
                ON submissions(status, assignment_id);

            -- Синхронизируем существующие группы из students в groups
            INSERT OR IGNORE INTO groups (name)
            SELECT DISTINCT group_name FROM students;
            """
        )
