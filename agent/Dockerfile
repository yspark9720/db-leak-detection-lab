FROM python:3.14-slim
RUN pip install --no-cache-dir "psycopg[binary]==3.3.11" anthropic==2.25.0
COPY agent.py claude_writer.py door.py /
USER nobody
CMD ["python", "-u", "/agent.py"]
