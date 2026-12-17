# Runs the EyalSec MCP server on stdio:
#   docker build -t eyalsec-mcp .
#   docker run --rm -i -e EYALSEC_API_KEY=es2_your_read_only_key eyalsec-mcp
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --create-home mcp
USER mcp
ENTRYPOINT ["eyalsec-mcp"]
