FROM python:3.12-slim-bookworm

USER root
ENV DEBIAN_FRONTEND=noninteractive
WORKDIR /python-docker
ENV CELERY_BROKER_URL redis://redis:6379/0
ENV CELERY_RESULT_BACKEND redis://redis:6379/0
ENV C_FORCE_ROOT true

#ARG PROXY_USER
#ARG PROXY_USER_PWD
#ARG HTTP_PROXY_URL
#ARG HTTPS_PROXY_URL

#RUN echo 'Acquire::http::Proxy "http://${PROXY_USER}:${PROXY_USER_PWD}@${HTTP_PROXY_URL}";' > /etc/apt/apt.conf.d/10proxy \
#        && echo 'Acquire::https::Proxy "http://${PROXY_USER}:${PROXY_USER_PWD}@${HTTPS_PROXY_URL}";' >> /etc/apt/apt.conf.d/10proxy

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    ca-certificates \
    python3-dev \
    build-essential \
    git \
    p7zip-full \
    systemd && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

COPY docker_files/requirements.txt requirements.txt
RUN pip3 install --no-cache-dir -r requirements.txt

# Installation native de DFIR-OGRE depuis Git via uv
RUN pip3 install --no-cache-dir uv && \
    git clone --depth 1 https://github.com/ANSSI-FR/dfir-ogre.git /opt/dfir-ogre && \
    cd /opt/dfir-ogre && \
    uv pip install --system --no-cache . && \
    git clone --depth 1 https://github.com/ANSSI-FR/dfir-ogre-plugin-windows.git /opt/dfir-ogre-plugin-windows && \
    sed -i 's|plugin_folder: dfir-ogre-plugin-windows/configuration/|plugin_folder: /opt/dfir-ogre-plugin-windows/configuration/|g' /opt/dfir-ogre/configuration/ogre.yaml

# --- Configure and Set Entrypoint ---
COPY docker_files/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh
ENTRYPOINT ["entrypoint.sh"]

COPY . .

RUN useradd -m -o -u 1000 appuser && chown -R appuser /python-docker
USER appuser
