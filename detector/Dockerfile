FROM python:3.14-slim
RUN pip install --no-cache-dir confluent-kafka==2.16.2 "psycopg[binary]==3.3.11"
COPY detector.py schema.sql /
USER nobody
CMD ["python", "-u", "/detector.py"]
