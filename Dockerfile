FROM node:22-alpine
WORKDIR /app
COPY package.json server.js durable-tasks.mjs ./
ENV MCP_HOST=0.0.0.0
ENV MCP_PORT=8080
ENV MCP_STATE_DIR=/data/tasks
EXPOSE 8080
CMD ["node", "server.js"]
