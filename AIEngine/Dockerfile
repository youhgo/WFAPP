FROM python:3.11-slim

WORKDIR /python-docker
ENV PYTHONUNBUFFERED=1
ENV HOME=/tmp

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

CMD ["celery", "-A", "tasks", "worker", "-Q", "ai", "--loglevel=info", "--concurrency=2"]
