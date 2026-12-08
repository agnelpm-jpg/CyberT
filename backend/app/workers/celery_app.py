"""Celery application configuration."""
from celery import Celery

from app.core.config import settings

celery_app = Celery(
    "cybert",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=[
        "app.workers.scan_tasks",
    ],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_routes={
        "app.workers.scan_tasks.run_scan": {"queue": "scan"},
        "app.workers.scan_tasks.run_due_schedules": {"queue": "scan"},
    },
    beat_schedule={
        "check-due-schedules-every-minute": {
            "task": "app.workers.scan_tasks.run_due_schedules",
            "schedule": 60.0,
        },
    },
    task_soft_time_limit=settings.MAX_SCAN_DURATION_SECS,
    task_time_limit=settings.MAX_SCAN_DURATION_SECS + 60,
)
