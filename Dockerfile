FROM node:24-alpine
WORKDIR /app
COPY server.mjs ./
ENV PORT=10000
EXPOSE 10000
USER node
CMD ["node", "server.mjs"]
