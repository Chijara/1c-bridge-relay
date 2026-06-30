FROM node:22-alpine
WORKDIR /app
COPY package.json server.js ./
ENV MCP_HOST=0.0.0.0
ENV MCP_PORT=8080
ENV MCP_OPEN_WORKER=1
EXPOSE 8080
CMD ["node", "server.js"]
