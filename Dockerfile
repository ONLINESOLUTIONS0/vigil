FROM node:20-alpine
WORKDIR /app
RUN apk add --no-cache openssl
COPY package.json ./
RUN npm install --omit=dev
COPY backend ./backend
COPY portal-ui ./portal-ui
COPY schema ./schema
RUN mkdir -p /app/data && chown -R node:node /app
USER node
EXPOSE 8080 8443 7660 7661 3478/udp 5060/udp
CMD ["node", "backend/src/server.js"]
