# The stock image plus pgaudit, which records who read which table and how many rows.
FROM postgres:17.12
RUN apt-get update && apt-get install -y --no-install-recommends postgresql-17-pgaudit && rm -rf /var/lib/apt/lists/*
RUN install -d -o postgres -g postgres -m 700 /audit
