FROM node:20.11-alpine
WORKDIR /app
COPY app.js .
RUN mkdir -p /var/log/app /data
EXPOSE 3000
CMD ["node", "app.js"]
