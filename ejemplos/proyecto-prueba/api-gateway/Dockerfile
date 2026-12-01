FROM node:latest

WORKDIR /usr/src/gateway
COPY . .
RUN npm install

ENV NODE_ENV=production
EXPOSE 3000
CMD ["node", "src/server.js"]
