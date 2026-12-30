FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY agent agent
COPY server server
COPY rules rules
COPY whitelist.txt .

RUN useradd homesoc && mkdir data && chown homesoc data
USER homesoc

EXPOSE 8000
CMD ["uvicorn", "server.main:create_app", "--factory", "--host", "0.0.0.0"]