import os

bind = "0.0.0.0:5000"
workers = 1
worker_class = "gthread"
threads = int(os.getenv("GUNICORN_THREADS", "200"))
timeout = 120
graceful_timeout = 30
keepalive = 5
errorlog = "-"
accesslog = None
loglevel = "info"

def post_worker_init(worker):
    from dashboard.app import _start_scheduler_once
    _start_scheduler_once()
    worker.log.info("APScheduler started in worker %s", worker.pid)

