# Grafana has no internet access here, so the PostgreSQL plugin is built into the image.
FROM grafana/grafana:13.4.1-slim
ENV GF_PATHS_PLUGINS=/opt/grafana-plugins
USER root
RUN mkdir -p "$GF_PATHS_PLUGINS" && chown grafana:0 "$GF_PATHS_PLUGINS"
USER grafana
RUN grafana cli --pluginsDir "$GF_PATHS_PLUGINS" plugins install grafana-postgresql-datasource 14.1.0
