FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app app
COPY synthetic synthetic
COPY scripts scripts
COPY migrations migrations
COPY alembic.ini pyproject.toml ./
RUN useradd --system --uid 10001 sentinel

FROM base AS test
COPY requirements-dev.txt .
RUN pip install --no-cache-dir -r requirements-dev.txt
COPY tests tests
USER sentinel
CMD ["pytest", "-p", "no:cacheprovider"]

FROM base AS runtime
USER sentinel
EXPOSE 8000
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
