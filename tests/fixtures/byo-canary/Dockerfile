FROM node:20.11-alpine
WORKDIR /app
RUN npm install express@4.21.2 --omit=dev
COPY server.js .
RUN mkdir -p /var/log/app
EXPOSE 3000
CMD ["node", "server.js"]
