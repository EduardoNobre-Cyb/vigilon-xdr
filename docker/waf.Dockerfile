FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install only the WAF's dependencies
COPY waf/requirements.txt ./waf-requirements.txt
RUN pip install --no-cache-dir -r waf-requirements.txt

# Copy only the waf/ package, not the whole project
COPY waf/ ./waf/

EXPOSE 5001

# Same command you use by hand: run waf/app.py as the "waf.app" module from /app
CMD ["python", "-m", "waf.app"]