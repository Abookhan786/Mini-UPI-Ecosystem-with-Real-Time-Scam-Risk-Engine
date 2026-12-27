FROM python:3.13-slim

WORKDIR /app

COPY simulator/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY shared /app/shared
COPY simulator /app/simulator

ENV PYTHONPATH=/app

CMD ["python", "simulator/run_simulation.py", "--count", "10500"]

