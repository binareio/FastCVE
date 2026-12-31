# FastAPI + Pydantic v1.x stack is not compatible with Python 3.12.
# Keep Python 3.11 until upgrading FastAPI/Pydantic to a Python-3.12-compatible combination.
FROM python:3.11-slim

ARG APP_VERSION=notset

ENV FCDB_HOME=/fastcve \
    INP_ENV_NAME=${INP_ENV_NAME} \
    PYTHONPATH=/fastcve \
    PATH=/fastcve:$PATH \
    APP_VERSION=${APP_VERSION}

WORKDIR ${FCDB_HOME}

COPY ./src/config/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

COPY ./src ${FCDB_HOME}

# Harden against Windows CRLF line endings: shell/config files are executed by
# /bin/sh|bash inside this Linux image, which chokes on a trailing \r. Strip it
# at build time so the image works regardless of the host's git/editor settings.
RUN find ${FCDB_HOME} -type f \( -name '*.sh' -o -name 'vars' -o -name '*.ini' \) \
        -exec sed -i 's/\r$//' {} +

EXPOSE 8000

CMD ["/bin/sh", "-c", "python -m web.prestart && exec uvicorn web.app:app ${FCDB_WEB_PARAMS:---host 0.0.0.0 --port 8000 --workers 4}"]
