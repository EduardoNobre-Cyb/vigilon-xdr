FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY gui/requirements.txt ./gui-requirements.txt
RUN pip install --no-cache-dir -r gui-requirements.txt

COPY gui/ ./gui/

EXPOSE 8080

WORKDIR /app/gui
CMD ["python", "server.py"]