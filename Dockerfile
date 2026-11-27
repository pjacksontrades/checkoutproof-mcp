FROM node:20-alpine
WORKDIR /app
COPY package.json server.js ./
# Zero dependencies, no secrets, no build step. Starts the stdio MCP server.
ENTRYPOINT ["node", "server.js"]
