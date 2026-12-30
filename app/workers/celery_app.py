from celery import Celery

from app.core.config import get_settings
from app.core.logging import setup_logging

setup_logging()
s = get_settings()
celery_app = Celery("sentinelops", broker=s.redis_url, include=["app.workers.tasks"])
celery_app.conf.update(
    task_serializer="json", accept_content=["json"], task_ignore_result=True,
    task_acks_late=True, task_reject_on_worker_lost=True, worker_prefetch_multiplier=1,
    task_time_limit=300, broker_connection_retry_on_startup=True,
    broker_transport_options={"socket_timeout": 2, "socket_connect_timeout": 1, "visibility_timeout": 3600},
    beat_schedule={"sweep-pending": {"task": "sentinelops.sweep", "schedule": 60.0}},
)
